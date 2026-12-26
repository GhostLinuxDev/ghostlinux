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

// Present the deploy key and accept node certificates signed by keys with
// enrolment permission.
func tlsConfig(secrets, name string) (*tls.Config, error) {
	err := config.CheckPrivateDir(secrets)
	if err != nil {
		return nil, err
	}
	err = config.CheckPrivateDir(filepath.Join(secrets, "deploy"))
	if err != nil {
		return nil, err
	}

	key, err := signing.Load(secrets)
	if err != nil {
		return nil, fmt.Errorf("load the deploy key: %w", err)
	}
	cert, err := deploykey.ClientCertificate(key)
	if err != nil {
		return nil, err
	}
	signers, err := nodeSigners(secrets)
	if err != nil {
		return nil, err
	}
	node, err := deploykey.NodeClient(signers, name)
	if err != nil {
		return nil, err
	}
	node.Certificates = []tls.Certificate{cert}
	return node, nil
}

// Only keys with enrolment permission may sign node certificates.
func nodeSigners(secrets string) ([]ed25519.PublicKey, error) {
	_, list, err := keylist.Read(secrets)
	if err != nil {
		return nil, err
	}
	var signers []ed25519.PublicKey
	for _, entry := range list.Keys {
		key, ok := entry.Key.Ed25519()
		if ok && list.Allows(entry.Key, keys.ScopeEnrol, "", keylist.Clock()) == nil {
			signers = append(signers, key)
		}
	}
	if len(signers) == 0 {
		return nil, errors.New("no key in the key list may sign node certificates")
	}
	return signers, nil
}

// ReissueDue detects certificates signed by a different deploy key so rotation
// needn't wait for normal renewal.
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

// RenewalDue reports whether the certificate is past half its lifetime.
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
