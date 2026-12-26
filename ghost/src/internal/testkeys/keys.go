// Package testkeys creates temporary operator credentials for ghost tests.
package testkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// DeployKey writes a fresh deploy key to a temporary credentials folder.
func DeployKey(t *testing.T, secrets string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	path := signing.Path(secrets)
	testutil.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	testutil.NoError(t, os.WriteFile(path, private.Seed(), 0600))
	return public, private
}

// GiveKeyList creates an initial root and deploy scopes as ghost root new would,
// returning the envelope for the image.
func GiveKeyList(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	testutil.NoError(t, err)
	deploy, err := signing.Load(secrets)
	testutil.NoError(t, err)
	list := keys.List{Name: keylist.Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}},
		{Key: keys.Ed25519Signer(deploy).Public(), Label: "deploy", Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	testutil.NoError(t, err)
	testutil.NoError(t, keylist.Write(secrets, envelope, false))
	return envelope
}
