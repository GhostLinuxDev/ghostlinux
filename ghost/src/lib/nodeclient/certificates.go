package nodeclient

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// tlsConfig returns the TLS config for a host's deploy API, and what checks
// the certificate the host presents.
func tlsConfig(secrets string) (*tls.Config, *hostVerifier, error) {
	err := config.CheckPrivateDir(secrets)
	if err != nil {
		return nil, nil, err
	}
	err = config.CheckPrivateDir(filepath.Join(secrets, "deploy"))
	if err != nil {
		return nil, nil, err
	}

	key, err := signing.Load(secrets)
	if err != nil {
		return nil, nil, fmt.Errorf("load the deploy key: %w", err)
	}
	cert, err := deploykey.ClientCertificate(key)
	if err != nil {
		return nil, nil, err
	}
	verifier, err := newHostVerifier(secrets)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, verifier, nil
}

// A hostVerifier checks the certificate a host presents: it must be signed
// by a deploy key in the operator's key list that may enrol.
type hostVerifier struct {
	signers []ed25519.PublicKey
}

// newHostVerifier returns the verifier for the hosts of secrets, from the
// key list.
func newHostVerifier(secrets string) (*hostVerifier, error) {
	_, list, err := keylist.Read(secrets)
	if err != nil {
		return nil, err
	}
	verifier := &hostVerifier{}
	for _, entry := range list.Keys {
		key, ok := entry.Key.Ed25519()
		if ok && list.Allows(entry.Key, keys.ScopeEnrol, "", keylist.Clock()) == nil {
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
	err := deploykey.CheckNode(certificates, v.signers, name, time.Now())
	if err != nil {
		return &tls.CertificateVerificationError{UnverifiedCertificates: certificates, Err: err}
	}
	return nil
}

// ReissueDue reports whether the host's certificate should be replaced at
// this deploy although it is not past half its life: when another key than
// the deploy key of secrets signed it. That moves nodes off a deploy key that
// is being rolled.
func (client *Client) ReissueDue(secrets string) bool {
	if client.Peer == nil {
		return false
	}
	_, err := os.Stat(keylist.Path(secrets))
	if err != nil {
		return false
	}
	key, err := signing.Load(secrets)
	if err != nil {
		return false
	}
	return !deploykey.SignedBy(client.Peer, key.Public().(ed25519.PublicKey))
}

// RenewalDue reports whether a host's certificate is past half its life,
// which is when ghost deploy renews it.
func RenewalDue(certificate *x509.Certificate, now time.Time) bool {
	if certificate == nil {
		return false
	}
	life := certificate.NotAfter.Sub(certificate.NotBefore)
	return now.After(certificate.NotBefore.Add(life / 2))
}

// DaysLeft is the number of whole days until a certificate expires.
func DaysLeft(certificate *x509.Certificate, now time.Time) int {
	return int(certificate.NotAfter.Sub(now).Hours() / 24)
}
