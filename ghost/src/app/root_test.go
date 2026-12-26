package app

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func TestRoot(t *testing.T) {
	t.Run("commands", func(t *testing.T) {
		secrets := operatorSecrets(t)
		for _, test := range []struct {
			subcommand string
			args       []string
		}{
			{"add", nil},
			{"remove", nil},
			{"new", []string{"main", "extra"}},
			{"rotate", nil},
		} {
			err := runRoot(test.subcommand, test.args, rootOptions{})
			if exit.Code(err) != exit.CodeUsage {
				t.Errorf("ghost root %s %q: %v", test.subcommand, test.args, err)
			}
		}
		rootAnswers(t, "", "main passphrase")
		err := runRoot("new", []string{"main"}, rootOptions{})
		if err != nil {
			t.Fatalf("new: %v", err)
		}
		rootAnswers(t, "main passphrase", "spare passphrase")
		err = runRoot("add", []string{"spare"}, rootOptions{})
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		list := mustOwnList(t, secrets)
		if list.Version != 2 || len(list.Keys) != 3 {
			t.Fatalf("after add: version %d with %d keys", list.Version, len(list.Keys))
		}
		rootAnswers(t, "main passphrase", "")
		err = runRoot("remove", []string{"spare"}, rootOptions{root: "main"})
		if err != nil {
			t.Fatalf("remove: %v", err)
		}
		list = mustOwnList(t, secrets)
		if list.Version != 3 || len(list.Keys) != 2 {
			t.Fatalf("after remove: version %d with %d keys", list.Version, len(list.Keys))
		}
	})
	t.Run("roots and key lists", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		deployPublic, err := signing.Generate(secrets)
		testutil.NoError(t, err)
		var out bytes.Buffer
		rootAnswers(t, "", "root passphrase")
		err = makeRoot(secrets, "root", &out)
		if err != nil {
			t.Fatalf("makeRoot: %v", err)
		}
		first, list := signedList(t, secrets)
		root, err := keylist.ReadPublicKey(rootkey.Path(secrets, "root") + ".pub")
		testutil.NoError(t, err)
		if list.Version != 1 || len(list.Keys) != 2 || list.Allows(root, keys.ScopeRoot, "", time.Now()) != nil {
			t.Fatalf("first list: %+v", list)
		}
		deploy, err := keys.ParsePublicKey(deployPublic)
		if err != nil || list.Allows(deploy, keys.ScopeDeploy, "demo", time.Now()) != nil {
			t.Fatalf("the deploy key cannot deploy: %v", err)
		}
		// What a node holds once enrolled with the root.
		node, err := keys.AcceptFirst(first, []keys.PublicKey{root}, time.Now())
		testutil.NoError(t, err)
		data, err := os.ReadFile(rootkey.Path(secrets, "root"))
		if err != nil || !passphrase.IsSealed(data) {
			t.Fatalf("the root is not sealed: %v", err)
		}
		err = makeRoot(secrets, "other", &out)
		if err == nil {
			t.Fatal("made a second first list")
		}

		// A key for CI that can deploy one app, for a year.
		rootAnswers(t, "root passphrase", "")
		ci, err := keys.ParsePublicKey("ed25519:" + strings.Repeat("ab", 32))
		testutil.NoError(t, err)
		options := keysOptions{label: "ci", scopes: "deploy", apps: "demo", expires: time.Now().AddDate(1, 0, 0).Format(time.DateOnly)}
		err = addKey(secrets, ci.String(), options, &out)
		if err != nil {
			t.Fatalf("addKey: %v", err)
		}
		second, _ := signedList(t, secrets)
		node, err = node.Accept(second, time.Now())
		if err != nil {
			t.Fatalf("a node refused version 2: %v", err)
		}
		if node.Allows(ci, keys.ScopeDeploy, "demo", time.Now()) != nil || node.Allows(ci, keys.ScopeDeploy, "other", time.Now()) == nil {
			t.Fatal("the CI key's apps are wrong")
		}
		err = addKey(secrets, ci.String(), keysOptions{}, &out)
		if err == nil {
			t.Fatal("added a key twice")
		}
		err = addKey(secrets, strings.Repeat("ab", 32), keysOptions{}, &out)
		if err == nil {
			t.Fatal("added a bare hex key")
		}

		// A second root, which can then sign alone.
		rootAnswers(t, "root passphrase", "spare passphrase")
		err = addRoot(secrets, "spare", rootOptions{root: "root"}, &out)
		if err != nil {
			t.Fatalf("addRoot: %v", err)
		}
		third, _ := signedList(t, secrets)
		node, err = node.Accept(third, time.Now())
		if err != nil {
			t.Fatalf("a node refused version 3: %v", err)
		}
		rootAnswers(t, "spare passphrase", "")
		err = removeKey(secrets, "ci", rootOptions{}, false, &out)
		if err == nil {
			t.Fatal("chose a root when two are on this machine")
		}
		// A root is removed with ghost root remove, and a deploy key without.
		err = removeKey(secrets, "root", rootOptions{root: "spare"}, false, &out)
		if err == nil || !strings.Contains(err.Error(), "ghost root remove") {
			t.Fatalf("ghost keys remove took a root: %v", err)
		}
		err = removeKey(secrets, "ci", rootOptions{root: "spare"}, true, &out)
		if err == nil || !strings.Contains(err.Error(), "not a root") {
			t.Fatalf("ghost root remove took a deploy key: %v", err)
		}
		err = removeKey(secrets, "root", rootOptions{root: "spare"}, true, &out)
		if err != nil {
			t.Fatalf("the spare root could not remove the first: %v", err)
		}
		fourth, list := signedList(t, secrets)
		node, err = node.Accept(fourth, time.Now())
		if err != nil {
			t.Fatalf("a node refused version 4: %v", err)
		}
		if list.Version != 4 || node.Allows(root, keys.ScopeRoot, "", time.Now()) == nil {
			t.Fatal("the first root is still in the list")
		}
		// The removed root can no longer sign, and the last root stays.
		rootAnswers(t, "root passphrase", "")
		err = removeKey(secrets, "ci", rootOptions{root: "root"}, false, &out)
		if err == nil {
			t.Fatal("a removed root signed")
		}
		rootAnswers(t, "spare passphrase", "")
		err = removeKey(secrets, "spare", rootOptions{}, true, &out)
		if err == nil {
			t.Fatal("removed the last root")
		}
		// A wrong passphrase changes nothing.
		rootAnswers(t, "wrong", "")
		err = removeKey(secrets, "ci", rootOptions{}, false, &out)
		if err == nil {
			t.Fatal("signed with a wrong passphrase")
		}
		_, list = signedList(t, secrets)
		if list.Version != 4 {
			t.Fatalf("version %d after failures", list.Version)
		}
		// An older list cannot be put back in place of the node's.
		_, err = node.Accept(second, time.Now())
		if err == nil {
			t.Fatal("a node took an older list")
		}
	})
	t.Run("needs a passphrase", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		answers(t, "", "")
		err := makeRoot(secrets, "root", &bytes.Buffer{})
		if err == nil {
			t.Fatal("made a root with no passphrase")
		}
		if config.Exists(rootkey.Path(secrets, "root")) || config.Exists(keylist.Path(secrets)) {
			t.Fatal("a failed root left files")
		}
		answers(t, "p", "p")
		err = makeRoot(secrets, "Bad Label", &bytes.Buffer{})
		if err == nil {
			t.Fatal("took an invalid label")
		}
	})
	t.Run("root file", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		rootAnswers(t, "root passphrase", "root passphrase")
		err := makeRoot(secrets, "root", &bytes.Buffer{})
		testutil.NoError(t, err)
		// The root goes to a USB stick, whose files have loose modes, without
		// its public key.
		stick := t.TempDir()
		moved := filepath.Join(stick, "root.key")
		err = os.Rename(rootkey.Path(secrets, "root"), moved)
		testutil.NoError(t, err)
		err = os.Chmod(moved, 0755)
		testutil.NoError(t, err)
		ci := "ed25519:" + strings.Repeat("ab", 32)
		err = addKey(secrets, ci, keysOptions{label: "ci"}, &bytes.Buffer{})
		if err == nil {
			t.Fatal("signed with no root on this machine")
		}
		err = addKey(secrets, ci, keysOptions{label: "ci", rootOptions: rootOptions{root: "root", rootFile: moved}}, &bytes.Buffer{})
		if err == nil {
			t.Fatal("took both --root and --root-file")
		}
		err = addKey(secrets, ci, keysOptions{label: "ci", rootOptions: rootOptions{rootFile: moved}}, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("--root-file: %v", err)
		}
		_, list := signedList(t, secrets)
		if list.Version != 2 {
			t.Fatalf("version %d", list.Version)
		}

		// With its public key beside it, a root not in the list is refused before
		// its passphrase is asked for.
		other := filepath.Join(t.TempDir(), "other")
		rootAnswers(t, "", "other passphrase")
		_, err = rootkey.Create(other, "other", rootkey.NewPassphrase)
		testutil.NoError(t, err)
		asked := answers(t)
		t.Setenv(rootkey.Passphrase.Variable, "")
		err = removeKey(secrets, "ci", rootOptions{rootFile: rootkey.Path(other, "other")}, false, &bytes.Buffer{})
		if err == nil || *asked != 0 {
			t.Fatalf("a root not in the list: %v, asked %d times", err, *asked)
		}
		// Without its public key, it is refused once opened.
		err = os.Remove(rootkey.Path(other, "other") + ".pub")
		testutil.NoError(t, err)
		t.Setenv(rootkey.Passphrase.Variable, "other passphrase")
		err = removeKey(secrets, "ci", rootOptions{rootFile: rootkey.Path(other, "other")}, false, &bytes.Buffer{})
		if err == nil {
			t.Fatal("a root not in the list signed")
		}
		_, list = signedList(t, secrets)
		if list.Version != 2 {
			t.Fatalf("version %d after a refused root", list.Version)
		}
	})
	// TestRootWithOldDeployKey makes the first list with a deploy key written as
	// bare hex, as ghost wrote them before keys named their algorithm.
	t.Run("old deploy key", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		deployPublic, err := signing.Generate(secrets)
		testutil.NoError(t, err)
		deploy, err := keys.ParsePublicKey(deployPublic)
		testutil.NoError(t, err)
		raw, _ := deploy.Ed25519()
		err = os.WriteFile(signing.Path(secrets)+".pub", []byte(hex.EncodeToString(raw)+"\n"), 0644)
		testutil.NoError(t, err)
		rootAnswers(t, "", "root passphrase")
		var out bytes.Buffer
		err = makeRoot(secrets, "root", &out)
		if err != nil {
			t.Fatalf("makeRoot: %v", err)
		}
		_, list := signedList(t, secrets)
		if list.Allows(deploy, keys.ScopeEnrol, "", time.Now()) != nil {
			t.Fatalf("list: %+v", list)
		}
	})
	// TestRootNeedsGoodDeployKey leaves no root behind when the deploy key
	// cannot be read.
	t.Run("needs a good deploy key", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		_, err := signing.Generate(secrets)
		testutil.NoError(t, err)
		err = os.WriteFile(signing.Path(secrets)+".pub", []byte("not a key\n"), 0644)
		testutil.NoError(t, err)
		rootAnswers(t, "", "root passphrase")
		err = makeRoot(secrets, "root", &bytes.Buffer{})
		if err == nil || config.Exists(filepath.Dir(rootkey.Path(secrets, "root"))) {
			t.Fatalf("a bad deploy key: %v, root left %v", err, config.Exists(filepath.Dir(rootkey.Path(secrets, "root"))))
		}
	})
	// A root made with no one to type takes its passphrase from
	// GHOST_NEW_ROOT_PASSPHRASE, as make check-rotate does, and the deploy key's
	// passphrase is never taken for a new one.
	t.Run("passphrase from the environment", func(t *testing.T) {
		secrets := filepath.Join(t.TempDir(), "secrets")
		answers(t)
		t.Setenv(rootkey.NewPassphrase.Variable, "new root passphrase")
		err := makeRoot(secrets, "root", &bytes.Buffer{})
		testutil.NoError(t, err)
		t.Setenv(rootkey.Passphrase.Variable, "new root passphrase")
		_, err = rootkey.OpenSigning(secrets, mustOwnList(t, secrets), "", "")
		if err != nil {
			t.Fatalf("the root does not open with the passphrase it was made with: %v", err)
		}
		t.Setenv(signing.Passphrase.Variable, "deploy passphrase")
		_, err = signing.Passphrase.Fresh()
		if !errors.Is(err, passphrase.ErrNoTerminal) {
			t.Fatalf("a new deploy key passphrase came from the environment: %v", err)
		}
	})
}
