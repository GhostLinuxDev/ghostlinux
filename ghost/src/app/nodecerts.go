package app

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"

	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployIssuer signs node certificates with a deploy key.
type deployIssuer struct {
	key ed25519.PrivateKey
}

// deployKeyCertificate describes a deploy key as the issuer of node
// certificates. It is no CA certificate: ghost checks a node's certificate
// against the key itself, so nothing else in it is trusted. Its name, the
// issuer on every node certificate, says nothing of GoHost, as a scanner sees
// it on the certificate a node serves.
func deployKeyCertificate(key ed25519.PublicKey) *x509.Certificate {
	sum := sha256.Sum256(key)
	return &x509.Certificate{
		Subject:            pkix.Name{CommonName: "deploy key " + keys.Ed25519Key(key).Fingerprint()},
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
	_, list, err := keylist.Read(secrets)
	if err != nil {
		return deployIssuer{}, err
	}
	key, err := signing.Load(secrets)
	if err != nil {
		return deployIssuer{}, err
	}
	err = list.Allows(keys.Ed25519Signer(key).Public(), keys.ScopeEnrol, "", keylist.Clock())
	if err != nil {
		return deployIssuer{}, fmt.Errorf("the deploy key cannot sign node certificates: %w", err)
	}
	return deployIssuer{key}, nil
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

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
