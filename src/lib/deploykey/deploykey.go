// Package deploykey uses one Ed25519 key for signing and deploy API
// authentication. GoHost trusts the presented key independently of certificate
// fields or CA.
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

// ClientCertificate wraps key in a self-signed deploy API certificate.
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

// RequireClient accepts only clients that prove possession of a listed key.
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

// RequireAllowedClient checks allowed on each connection to pick up changes.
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

// SignedBy verifies only the signature because deploy keys aren't CAs.
func SignedBy(certificate *x509.Certificate, key ed25519.PublicKey) bool {
	parent := &x509.Certificate{PublicKey: key, PublicKeyAlgorithm: x509.Ed25519}
	return parent.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil
}

// IssuerCertificate uses a common name and no key ID to avoid linking nodes by
// signer. Go selects candidate roots by issuer name, so changing it would force
// re-enrolment.
func IssuerCertificate(key ed25519.PublicKey) *x509.Certificate {
	return &x509.Certificate{
		Subject:            pkix.Name{CommonName: "CA"},
		PublicKey:          key,
		PublicKeyAlgorithm: x509.Ed25519,
	}
}

// NodeClient verifies name using only the supplied deploy keys as roots.
func NodeClient(signers []ed25519.PublicKey, name string) (*tls.Config, error) {
	roots, err := nodeRoots(signers)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: name}, nil
}

// Go trusts pool entries without checking their self-signatures. A disposable key
// can therefore sign local CA wrappers for the deploy public keys.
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
