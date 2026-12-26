package rootkey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func init() {
	// The real round count takes a noticeable time on every open.
	passphrase.Rounds = 1000
}

// noTerminal makes every question for a passphrase fail, so that only the
// variables give one.
func noTerminal(t *testing.T) {
	t.Helper()
	original := passphrase.Ask
	passphrase.Ask = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	t.Cleanup(func() { passphrase.Ask = original })
}

// listOf is a key list whose roots are the keys given, labelled in turn.
func listOf(t *testing.T, labels []string, roots ...*keys.HybridKey) *keys.List {
	t.Helper()
	list := &keys.List{Name: keylist.Name, Version: 1}
	for i, root := range roots {
		list.Keys = append(list.Keys, keys.Entry{Key: root.Public(), Label: labels[i], Scopes: []string{keys.ScopeRoot}})
	}
	return list
}

func TestCreate(t *testing.T) {
	noTerminal(t)
	secrets := filepath.Join(t.TempDir(), "secrets")
	_, err := Create(secrets, "main", NewPassphrase)
	if err == nil {
		t.Error("made a root with no passphrase")
	}
	t.Setenv(NewPassphrase.Variable, "correct horse")
	_, err = Create(secrets, "Main!", NewPassphrase)
	if err == nil {
		t.Error("made a root with an invalid label")
	}
	key, err := Create(secrets, "main", NewPassphrase)
	testutil.NoError(t, err)
	data, err := os.ReadFile(Path(secrets, "main"))
	if err != nil || !passphrase.IsSealed(data) {
		t.Fatalf("the root is not sealed: %v", err)
	}
	public, err := keylist.ReadPublicKey(Path(secrets, "main") + ".pub")
	if err != nil || !public.Equal(key.Public()) {
		t.Errorf("public key %s, %v; want %s", public, err, key.Public())
	}
	_, err = Create(secrets, "main", NewPassphrase)
	if err == nil {
		t.Error("made a second root with the same label")
	}
}

func TestOpenSigning(t *testing.T) {
	noTerminal(t)
	secrets := filepath.Join(t.TempDir(), "secrets")
	t.Setenv(NewPassphrase.Variable, "correct horse")
	main, err := Create(secrets, "main", NewPassphrase)
	testutil.NoError(t, err)
	spare, err := Create(secrets, "spare", NewPassphrase)
	testutil.NoError(t, err)
	away, err := Create(filepath.Join(t.TempDir(), "secrets"), "away", NewPassphrase)
	testutil.NoError(t, err)

	one := listOf(t, []string{"main"}, main)
	both := listOf(t, []string{"main", "spare"}, main, spare)
	_, err = OpenSigning(secrets, one, "", "")
	if err == nil || !strings.Contains(err.Error(), "needs a passphrase") {
		t.Errorf("opened a root with no passphrase: %v", err)
	}
	t.Setenv(Passphrase.Variable, "correct horse")
	tests := []struct {
		name        string
		list        *keys.List
		label, file string
		want        *keys.HybridKey
	}{
		{"the only root here", one, "", "", main},
		{"by label", both, "spare", "", spare},
		{"by file", both, "", Path(secrets, "spare"), spare},
		{"two roots here", both, "", "", nil},
		{"both a label and a file", both, "main", Path(secrets, "main"), nil},
		{"a root not in the list", one, "spare", "", nil},
		{"a file not in the list", one, "", Path(secrets, "spare"), nil},
		{"an invalid label", one, "../main", "", nil},
		{"no root of the list here", listOf(t, []string{"away"}, away), "", "", nil},
	}
	for _, test := range tests {
		root, err := OpenSigning(secrets, test.list, test.label, test.file)
		if test.want == nil {
			if err == nil {
				t.Errorf("%s: opened %q", test.name, root.Label)
			}
			continue
		}
		if err != nil || !root.Key.Public().Equal(test.want.Public()) {
			t.Errorf("%s: opened %q, %v", test.name, root.Label, err)
		}
	}

	t.Setenv(Passphrase.Variable, "wrong")
	_, err = OpenSigning(secrets, one, "", "")
	if err == nil {
		t.Error("opened a root with the wrong passphrase")
	}
	err = os.Chmod(Path(secrets, "main"), 0644)
	testutil.NoError(t, err)
	t.Setenv(Passphrase.Variable, "correct horse")
	_, err = OpenSigning(secrets, one, "", "")
	if err == nil {
		t.Error("opened a root that others can read")
	}
}
