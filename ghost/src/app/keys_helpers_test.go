package app

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// giveKeyList writes the operator's key list in secrets, as ghost root new
// would: a new root, and the deploy key in secrets with the deploy scopes.
// It returns the list's envelope, which an image would carry.
func giveKeyList(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		t.Fatal(err)
	}
	list := keys.List{Name: keylist.Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}},
		{Key: keys.Ed25519Signer(deploy).Public(), Label: "deploy", Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	err = keylist.Write(secrets, envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// bakedKeyring returns the keyring of a node whose image carried envelope:
// it holds the list and its roots, as GoHost takes them at boot.
func bakedKeyring(t *testing.T, envelope keys.Envelope) *keys.Keyring {
	t.Helper()
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

// nodeCertificate returns a certificate for a new node key with names,
// signed by the deploy key, as ghost enrol gives a node.
func nodeCertificate(t *testing.T, deploy ed25519.PrivateKey, names ...string) tls.Certificate {
	t.Helper()
	request, key := nodeRequest(t)
	_, certificate, err := nodecert.Issuer{Key: deploy}.Issue(request, names)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{certificate.Raw}, PrivateKey: key, Leaf: certificate}
}

// noUpdates stands for the update client every GoHost this ghost works with
// has, for a fake node with no updates to report.
func noUpdates() any {
	return map[string]any{}
}

// nodeRequest returns a certificate request from a new key, as a node sends.
func nodeRequest(t *testing.T) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request, key
}
