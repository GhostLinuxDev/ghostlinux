// Package deploykey lets one Ed25519 key both sign releases and identify its
// holder to the deploy API. ghost presents the key in a certificate it makes
// for each run, and GoHost accepts the key itself, so the certificate needs
// no CA and none of its fields are trusted.
package deploykey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// ClientCertificate returns a self-signed certificate that presents key to
// the deploy API.
func ClientCertificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "GoHost deployer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// RequireClient makes config accept only clients holding the private half of
// one of keys. TLS itself checks that a client holds the key it presents.
func RequireClient(config *tls.Config, keys []ed25519.PublicKey) {
	RequireAllowedClient(config, func(presented ed25519.PublicKey) error {
		for _, key := range keys {
			if key.Equal(presented) {
				return nil
			}
		}
		return errors.New("the client's deploy key is not one this host accepts")
	})
}

// RequireAllowedClient makes config accept only clients holding the private
// half of a key that allowed accepts, asked at each connection so that what
// it accepts may change.
func RequireAllowedClient(config *tls.Config, allowed func(ed25519.PublicKey) error) {
	config.ClientAuth = tls.RequireAnyClientCert
	// VerifyConnection also runs when a session is resumed.
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("the client presented no deploy key")
		}
		presented, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("the client did not present an Ed25519 key")
		}
		return allowed(presented)
	}
}

// SignedBy reports whether key signed certificate, as a deploy key signs a
// node's certificate. The key is no CA, so the check is of the signature
// alone.
func SignedBy(certificate *x509.Certificate, key ed25519.PublicKey) bool {
	parent := &x509.Certificate{PublicKey: key, PublicKeyAlgorithm: x509.Ed25519}
	return parent.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil
}

// CheckNode checks the certificate chain a node presents: its first
// certificate must be signed by one of keys, valid at now, for a server and
// not a CA, and for name.
func CheckNode(certificates []*x509.Certificate, keys []ed25519.PublicKey, name string, now time.Time) error {
	if len(certificates) == 0 {
		return errors.New("the node presented no certificate")
	}
	leaf := certificates[0]
	signed := false
	for _, key := range keys {
		if SignedBy(leaf, key) {
			signed = true
			break
		}
	}
	if !signed {
		return errors.New("the node's certificate is not signed by a deploy key that may enrol")
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("the node's certificate is valid only from %s to %s", leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return errors.New("the node's certificate is not one for a server")
	}
	return leaf.VerifyHostname(name)
}

// NodeClient returns a TLS config that accepts a node whose certificate one
// of keys signed, for name. Go's own checks know no deploy key, so they are
// replaced by CheckNode.
func NodeClient(keys []ed25519.PublicKey, name string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			return CheckNode(state.PeerCertificates, keys, name, time.Now())
		},
	}
}
