package app

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func TestKeys(t *testing.T) {
	secrets := operatorSecrets(t)
	rootAnswers(t, "", "root passphrase")
	testutil.NoError(t, runKeys("root", "new", nil, keysOptions{}))
	rootAnswers(t, "root passphrase", "")
	ci := "ed25519:" + strings.Repeat("ab", 32)
	for _, test := range []struct {
		subcommand string
		args       []string
	}{
		{"add", nil},
		{"remove", nil},
		{"", []string{"extra"}},
		{"add", []string{ci, "extra"}},
		{"rotate", nil},
	} {
		err := runKeys("keys", test.subcommand, test.args, keysOptions{})
		if exit.Code(err) != exit.CodeUsage {
			t.Errorf("ghost keys %s %q: %v", test.subcommand, test.args, err)
		}
	}
	err := runKeys("keys", "add", []string{ci}, keysOptions{label: "ci", scopes: "deploy", apps: "demo"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	list := mustOwnList(t, secrets)
	if list.Version != 2 || len(list.Keys) != 3 {
		t.Fatalf("after add: version %d with %d keys", list.Version, len(list.Keys))
	}
	err = runKeys("keys", "", nil, keysOptions{asJSON: true})
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	err = runKeys("keys", "remove", []string{"root"}, keysOptions{})
	if err == nil {
		t.Fatal("ghost keys removed a root")
	}
	err = runKeys("keys", "remove", []string{"ci"}, keysOptions{})
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	list = mustOwnList(t, secrets)
	if list.Version != 3 || len(list.Keys) != 2 {
		t.Fatalf("after remove: version %d with %d keys", list.Version, len(list.Keys))
	}
}

func mustEnvelope(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	envelope, _ := signedList(t, secrets)
	return envelope
}

// rootAnswers gives the signing root's passphrase from the environment, as
// make check-deploy would, and a new root's at the prompt, twice.
func rootAnswers(t *testing.T, signing, made string) {
	t.Helper()
	answers(t, made, made)
	t.Setenv(rootkey.Passphrase.Variable, signing)
}

func signedList(t *testing.T, secrets string) (keys.Envelope, *keys.List) {
	t.Helper()
	envelope, list, err := keylist.Read(secrets)
	testutil.NoError(t, err)
	return envelope, list
}

func mustOwnList(t *testing.T, secrets string) *keys.List {
	t.Helper()
	_, list := signedList(t, secrets)
	return list
}

// operatorSecrets runs the test outside any app, so that ghost root and
// ghost keys use the operator's secrets folder, and returns that folder,
// which holds a deploy key.
func operatorSecrets(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	secrets := filepath.Join(config, "ghost")
	_, err := signing.Generate(secrets)
	testutil.NoError(t, err)
	return secrets
}
