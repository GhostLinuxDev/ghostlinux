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
	"math/big"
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

// IssuerCertificate describes a deploy key as the issuer of node
// certificates, to sign one with. A scanner sees the issuer's name on the
// certificate a node serves, so it is the same for every key, and there is no
// key ID, which would tell that two nodes share a deploy key. Go finds the
// keys to try by this name and then checks the signature. Changing the name
// has ghost refuse every node until it is enrolled again.
func IssuerCertificate(key ed25519.PublicKey) *x509.Certificate {
	return &x509.Certificate{
		Subject:            pkix.Name{CommonName: "CA"},
		PublicKey:          key,
		PublicKeyAlgorithm: x509.Ed25519,
	}
}

// NodeClient returns a TLS config that accepts a node whose certificate one
// of signers signed, for name. Go checks the certificate, with the deploy
// keys as its only roots.
func NodeClient(signers []ed25519.PublicKey, name string) (*tls.Config, error) {
	roots, err := nodeRoots(signers)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: name}, nil
}

// nodeRoots returns a pool that holds each of signers as a CA, which is how
// Go takes the keys it is to trust. The CA certificates are made here, for
// this run, and need only the public keys: Go trusts a root for being in the
// pool and does not check its signature, so a key made for the purpose and
// then dropped signs them.
func nodeRoots(signers []ed25519.PublicKey) (*x509.CertPool, error) {
	_, throwaway, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	roots := x509.NewCertPool()
	for _, key := range signers {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               IssuerCertificate(key).Subject,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			// It signs node certificates only, and no other CA.
			MaxPathLenZero: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key, throwaway)
		if err != nil {
			return nil, err
		}
		root, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		roots.AddCert(root)
	}
	return roots, nil
}
