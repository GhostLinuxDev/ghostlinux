package app

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// A nodeIssuer signs node certificates: a deploy key in the operator's key
// list, or the host CA on a machine with no key list.
type nodeIssuer interface {
	issue(request *x509.CertificateRequest, names []string) ([]byte, *x509.Certificate, error)
}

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

// prepareIssuer returns what signs node certificates on this machine: the
// deploy key, once there is a key list that lets it enrol, and the host CA,
// made the first time, until then.
func prepareIssuer(secrets, host string) (nodeIssuer, error) {
	if !exists(keyListPath(secrets)) {
		return prepareHostCA(secrets, host)
	}
	return listIssuer(secrets)
}

// listIssuer returns the deploy key as the issuer of node certificates, if
// the key list lets it enrol.
func listIssuer(secrets string) (nodeIssuer, error) {
	_, list, err := readKeyListFile(secrets)
	if err != nil {
		return nil, err
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return nil, err
	}
	err = list.Allows(keys.Ed25519Signer(key).Public(), keys.ScopeEnrol, "", keyClock())
	if err != nil {
		return nil, fmt.Errorf("the deploy key cannot sign node certificates: %w", err)
	}
	return deployIssuer{key}, nil
}

// renewalIssuer returns what renews node certificates during a deploy.
func renewalIssuer(secrets string) (nodeIssuer, error) {
	if exists(keyListPath(secrets)) {
		return listIssuer(secrets)
	}
	return renewalCA(secrets)
}

// reissueDue reports whether the host's certificate should be replaced at
// this deploy although it is not past half its life: when this machine signs
// node certificates with its deploy key, and another key or the host CA
// signed it. That moves nodes off the host CA, and off a deploy key that is
// being rolled.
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

// A hostVerifier checks the certificate a host presents: one signed by the
// host CA, as nodes have had, or by a deploy key in the operator's key list
// that may enrol.
type hostVerifier struct {
	roots   *x509.CertPool
	signers []ed25519.PublicKey
}

// newHostVerifier returns the verifier for the hosts of secrets, from
// host-ca.pem in credentials, if there is one, and the key list.
func newHostVerifier(secrets, credentials string) (*hostVerifier, error) {
	verifier := &hostVerifier{}
	pem, err := os.ReadFile(filepath.Join(credentials, "host-ca.pem"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		verifier.roots = x509.NewCertPool()
		if !verifier.roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("host-ca.pem contains no valid CA certificates")
		}
	}
	if exists(keyListPath(secrets)) {
		_, list, err := readKeyListFile(secrets)
		if err != nil {
			return nil, err
		}
		for _, entry := range list.Keys {
			key, ok := entry.Key.Ed25519()
			if ok && list.Allows(entry.Key, keys.ScopeEnrol, "", keyClock()) == nil {
				verifier.signers = append(verifier.signers, key)
			}
		}
	}
	if verifier.roots == nil && len(verifier.signers) == 0 {
		return nil, errors.New("no host is trusted yet: run ghost enrol to enrol a host")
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
	if v.roots != nil {
		intermediates := x509.NewCertPool()
		for _, certificate := range certificates[1:] {
			intermediates.AddCert(certificate)
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: v.roots, Intermediates: intermediates, DNSName: name, CurrentTime: now})
		if err == nil {
			return nil
		}
	}
	signed := false
	for _, key := range v.signers {
		if signedByKey(leaf, key) {
			signed = true
			break
		}
	}
	if !signed {
		return errors.New("the host's certificate is signed by neither the host CA nor a deploy key in the key list that may enrol")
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
