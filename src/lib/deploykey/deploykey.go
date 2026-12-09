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
