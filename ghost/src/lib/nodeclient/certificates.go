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

// tlsConfig returns the TLS config for a host's deploy API, at name. It
// presents the deploy key of secrets, and accepts a host whose certificate is
// signed by a deploy key in the key list that may enrol.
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

// nodeSigners returns the deploy keys in the key list of secrets that may
// enrol, and so sign node certificates.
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
