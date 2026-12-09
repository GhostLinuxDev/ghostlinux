package app

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployIssuer signs node certificates with a deploy key.
type deployIssuer struct {
	key ed25519.PrivateKey
}

// deployKeyCertificate describes a deploy key as the issuer of node
// certificates. It is no CA certificate: ghost checks a node's certificate
// against the key itself, so nothing else in it is trusted.
func deployKeyCertificate(key ed25519.PublicKey) *x509.Certificate {
	sum := sha256.Sum256(key)
	return &x509.Certificate{
		Subject:            pkix.Name{CommonName: "GoHost deploy key " + keys.Ed25519Key(key).Fingerprint()},
		SubjectKeyId:       sum[:20],
		PublicKey:          key,
		PublicKeyAlgorithm: x509.Ed25519,
	}
}

func (d deployIssuer) issue(request *x509.CertificateRequest, names []string) ([]byte, *x509.Certificate, error) {
	return issueNodeCertificate(request, names, deployKeyCertificate(d.key.Public().(ed25519.PublicKey)), d.key)
}

// nodeIssuer returns the deploy key as the issuer of node certificates, if
// the key list lets it enrol.
func nodeIssuer(secrets string) (deployIssuer, error) {
	_, list, err := readKeyListFile(secrets)
	if err != nil {
		return deployIssuer{}, err
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return deployIssuer{}, err
	}
	err = list.Allows(keys.Ed25519Signer(key).Public(), keys.ScopeEnrol, "", keyClock())
	if err != nil {
		return deployIssuer{}, fmt.Errorf("the deploy key cannot sign node certificates: %w", err)
	}
	return deployIssuer{key}, nil
}

// reissueDue reports whether the host's certificate should be replaced at
// this deploy although it is not past half its life: when another key signed
// it. That moves nodes off a deploy key that is being rolled.
func (client *deployClient) reissueDue(dir string, config appConfig) bool {
	if client.peer == nil {
		return false
	}
	secrets, err := secretsDir(dir, config)
	if err != nil || !exists(keyListPath(secrets)) {
		return false
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return false
	}
	return !signedByKey(client.peer, key.Public().(ed25519.PublicKey))
}

// signedByKey reports whether key signed certificate.
func signedByKey(certificate *x509.Certificate, key ed25519.PublicKey) bool {
	parent := deployKeyCertificate(key)
	return parent.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil
}

// A hostVerifier checks the certificate a host presents: it must be signed
// by a deploy key in the operator's key list that may enrol.
type hostVerifier struct {
	signers []ed25519.PublicKey
}

// newHostVerifier returns the verifier for the hosts of secrets, from the
// key list.
func newHostVerifier(secrets string) (*hostVerifier, error) {
	_, list, err := readKeyListFile(secrets)
	if err != nil {
		return nil, err
	}
	verifier := &hostVerifier{}
	for _, entry := range list.Keys {
		key, ok := entry.Key.Ed25519()
		if ok && list.Allows(entry.Key, keys.ScopeEnrol, "", keyClock()) == nil {
			verifier.signers = append(verifier.signers, key)
		}
	}
	if len(verifier.signers) == 0 {
		return nil, errors.New("no key in the key list may sign node certificates")
	}
	return verifier, nil
}

// verify checks the certificate a host presented for name. A failure is a
// tls.CertificateVerificationError, as Go's own checks give, so that ghost
// enrol can offer to check a new node's fingerprint.
func (v *hostVerifier) verify(state tls.ConnectionState, name string) error {
	certificates := state.PeerCertificates
	if len(certificates) == 0 {
		return errors.New("the host presented no certificate")
	}
	err := v.check(certificates, name, time.Now())
	if err != nil {
		return &tls.CertificateVerificationError{UnverifiedCertificates: certificates, Err: err}
	}
	return nil
}

func (v *hostVerifier) check(certificates []*x509.Certificate, name string, now time.Time) error {
	leaf := certificates[0]
	signed := false
	for _, key := range v.signers {
		if signedByKey(leaf, key) {
			signed = true
			break
		}
	}
	if !signed {
		return errors.New("the host's certificate is not signed by a deploy key in the key list that may enrol")
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("the host's certificate is valid only from %s to %s", leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	if leaf.IsCA || !hasServerAuth(leaf) {
		return errors.New("the host's certificate is not one for a server")
	}
	return leaf.VerifyHostname(name)
}

func hasServerAuth(certificate *x509.Certificate) bool {
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

// nodeCertificateDays is how long a node's certificate lasts. ghost enrol
// renews it, and so does ghost deploy once it is past half its life.
const nodeCertificateDays = 365

// issueNodeCertificate signs a certificate for the key in a node's request
// with signer, whose certificate or description is parent.
func issueNodeCertificate(request *x509.CertificateRequest, names []string, parent *x509.Certificate, signer crypto.Signer) ([]byte, *x509.Certificate, error) {
	err := request.CheckSignature()
	if err != nil {
		return nil, nil, fmt.Errorf("the node's certificate request is not signed by its key: %w", err)
	}
	if len(names) == 0 {
		return nil, nil, errors.New("a node certificate needs at least one name")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	// It starts an hour back, as ghost's other certificates do, so a peer
	// whose clock has drifted behind accepts one that was just issued.
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, nodeCertificateDays),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Never a CA: a node cannot sign for another.
		BasicConstraintsValid: true,
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, request.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), certificate, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
