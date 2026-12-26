package keylist

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// testList is a first key list, with a root labelled "main" and a deploy
// key labelled "laptop", written to secrets and signed by the root.
func testList(t *testing.T, secrets string) (*keys.HybridKey, *keys.List) {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	testutil.NoError(t, err)
	laptop, _, err := ed25519.GenerateKey(nil)
	testutil.NoError(t, err)
	list := keys.List{Name: Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "main", Scopes: []string{keys.ScopeRoot}},
		{Key: keys.Ed25519Key(laptop), Label: "laptop", Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	testutil.NoError(t, err)
	testutil.NoError(t, Write(secrets, envelope, false))
	_, current, err := Read(secrets)
	testutil.NoError(t, err)
	return root, current
}

func TestSignNext(t *testing.T) {
	secrets := t.TempDir()
	root, current := testList(t, secrets)
	envelope, _, err := Read(secrets)
	testutil.NoError(t, err)
	err = Write(secrets, envelope, false)
	if err == nil {
		t.Error("Write replaced the key list without replace")
	}

	next := Next(current)
	if next.Version != 2 || len(next.Keys) != 2 {
		t.Fatalf("Next = version %d with %d keys", next.Version, len(next.Keys))
	}
	ci, _, err := ed25519.GenerateKey(nil)
	testutil.NoError(t, err)
	next.Keys = append(next.Keys, keys.Entry{Key: keys.Ed25519Key(ci), Label: "ci", Scopes: []string{keys.ScopeDeploy}})
	if len(current.Keys) != 2 {
		t.Fatal("changing the next list changed the current one")
	}

	other, err := keys.GenerateHybridKey()
	testutil.NoError(t, err)
	err = SignNext(secrets, current, next, other)
	if err == nil {
		t.Error("a key that is not a root of the list signed its next version")
	}
	testutil.NoError(t, SignNext(secrets, current, next, root))
	_, written, err := Read(secrets)
	testutil.NoError(t, err)
	_, found := written.Find(keys.Ed25519Key(ci))
	if written.Version != 2 || !found {
		t.Errorf("the written list is version %d, with the new key %t", written.Version, found)
	}
}

func TestRemove(t *testing.T) {
	_, current := testList(t, t.TempDir())
	laptop := current.Keys[1].Key
	tests := []struct {
		name, match string
		root        bool
		want        string
	}{
		{"a key by label", "laptop", false, ""},
		{"a key by fingerprint", laptop.Fingerprint(), false, ""},
		{"a key by its text", laptop.String(), false, ""},
		{"a root as a key", "main", false, "is a root"},
		{"a key as a root", "laptop", true, "is not a root"},
		{"the last root", "main", true, "no root"},
		{"no such key", "phone", false, "0 keys"},
	}
	for _, test := range tests {
		next := Next(current)
		removed, err := Remove(&next, test.match, test.root)
		if test.want == "" {
			if err != nil || !removed.Key.Equal(laptop) || len(next.Keys) != 1 {
				t.Errorf("%s: removed %s, %d keys left, %v", test.name, removed.Label, len(next.Keys), err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want an error saying %q", test.name, err, test.want)
		}
	}
}

func TestReadPublicKey(t *testing.T) {
	dir := t.TempDir()
	public, _, err := ed25519.GenerateKey(nil)
	testutil.NoError(t, err)
	want := keys.Ed25519Key(public)
	files := map[string]string{
		"named.pub": want.String() + "\n",
		"bare.pub":  hex.EncodeToString(public) + "\n",
		"short.pub": hex.EncodeToString(public[:16]),
		"bad.pub":   "nonsense:00",
	}
	for name, text := range files {
		testutil.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0644))
	}
	for _, name := range []string{"named.pub", "bare.pub"} {
		key, err := ReadPublicKey(filepath.Join(dir, name))
		if err != nil || !key.Equal(want) {
			t.Errorf("%s: %s, %v", name, key, err)
		}
	}
	for _, name := range []string{"short.pub", "bad.pub", "missing.pub"} {
		_, err := ReadPublicKey(filepath.Join(dir, name))
		if err == nil {
			t.Errorf("%s: read a key", name)
		}
	}
}

func TestMissingKeyListNamesLocation(t *testing.T) {
	dir := t.TempDir()
	_, _, err := Read(dir)
	if err == nil || !strings.Contains(err.Error(), Path(dir)) || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("missing list: %v", err)
	}
}
