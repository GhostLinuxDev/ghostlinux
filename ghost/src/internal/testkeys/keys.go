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
	err = os.MkdirAll(filepath.Dir(path), 0700)
	testutil.NoError(t, err)
	err = os.WriteFile(path, private.Seed(), 0600)
	testutil.NoError(t, err)
	return public, private
}

// GiveKeyList writes the operator's key list in secrets, as ghost root new
// would: a new root, and the deploy key in secrets with the deploy scopes.
// It returns the list's envelope, which an image would carry.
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
	err = keylist.Write(secrets, envelope, false)
	testutil.NoError(t, err)
	return envelope
}
