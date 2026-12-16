package app

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func init() {
	// The real round count takes a noticeable time on every open.
	passphrase.Rounds = 1000
}

// answers replaces the passphrase prompt with replies given in turn, and
// returns a count of the times ghost asked.
func answers(t *testing.T, replies ...string) *int {
	t.Helper()
	asked := new(int)
	original := passphrase.Ask
	passphrase.Ask = func(string) (string, error) {
		if *asked >= len(replies) {
			return "", passphrase.ErrNoTerminal
		}
		*asked++
		return replies[*asked-1], nil
	}
	t.Cleanup(func() { passphrase.Ask = original })
	t.Setenv(deployKey.Variable, "")
	return asked
}

func TestDeployKeyPassphrase(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	public, err := generateDeployKey(secrets)
	if err != nil {
		t.Fatal(err)
	}
	path := deployKeyPath(secrets)
	plain, err := os.ReadFile(path)
	if err != nil || len(plain) != ed25519.SeedSize {
		t.Fatalf("a new key has a passphrase: %d bytes, %v", len(plain), err)
	}
	answers(t, "first passphrase", "first passphrase")
	_, err = setPassphrase(secrets)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || !passphrase.IsSealed(data) || info.Mode().Perm() != 0600 {
		t.Fatalf("generated key file: sealed %v, %v, %v, %v", passphrase.IsSealed(data), info, err, statErr)
	}
	matches := func(key ed25519.PrivateKey) bool {
		return keys.Ed25519Key(key.Public().(ed25519.PublicKey)).String() == public
	}

	// A wrong passphrase gets another try, and the key is then kept for the run.
	asked := answers(t, "wrong", "first passphrase")
	key, err := loadDeployKey(secrets)
	if err != nil || !matches(key) || *asked != 2 {
		t.Fatalf("load after one wrong try: %v, asked %d times", err, *asked)
	}
	key, err = loadDeployKey(secrets)
	if err != nil || !matches(key) || *asked != 2 {
		t.Fatalf("second load: %v, asked %d times", err, *asked)
	}

	// Three wrong tries end it.
	delete(deployKeys, path)
	asked = answers(t, "a", "b", "c", "first passphrase")
	_, err = loadDeployKey(secrets)
	if !errors.Is(err, passphrase.ErrWrong) || *asked != passphrase.Attempts {
		t.Fatalf("three wrong tries: %v, asked %d times", err, *asked)
	}

	// With nowhere to ask, the environment supplies it, once.
	asked = answers(t)
	_, err = loadDeployKey(secrets)
	if !errors.Is(err, passphrase.ErrNoTerminal) {
		t.Fatalf("no terminal and no variable: %v", err)
	}
	t.Setenv(deployKey.Variable, "wrong")
	_, err = loadDeployKey(secrets)
	if !errors.Is(err, passphrase.ErrWrong) {
		t.Fatalf("wrong passphrase in the environment: %v", err)
	}
	t.Setenv(deployKey.Variable, "first passphrase")
	key, err = loadDeployKey(secrets)
	if err != nil || !matches(key) || *asked != 0 {
		t.Fatalf("passphrase from the environment: %v, asked %d times", err, *asked)
	}

	// Changing the passphrase keeps the key.
	answers(t, "first passphrase", "second passphrase", "second passphrase")
	changed, err := setPassphrase(secrets)
	if err != nil || !changed {
		t.Fatalf("change passphrase: changed %v, %v", changed, err)
	}
	answers(t, "second passphrase")
	key, err = loadDeployKey(secrets)
	if err != nil || !matches(key) {
		t.Fatalf("load with the new passphrase: %v", err)
	}
	delete(deployKeys, path)
	answers(t, "first passphrase", "first passphrase", "first passphrase")
	_, err = loadDeployKey(secrets)
	if !errors.Is(err, passphrase.ErrWrong) {
		t.Fatalf("the old passphrase still works: %v", err)
	}

	// So does removing it, which needs the passphrase.
	answers(t, "wrong", "wrong", "wrong")
	_, err = removePassphrase(secrets)
	if !errors.Is(err, passphrase.ErrWrong) {
		t.Fatalf("removed with a wrong passphrase: %v", err)
	}
	answers(t, "second passphrase")
	removed, err := removePassphrase(secrets)
	if err != nil || !removed {
		t.Fatalf("remove: removed %v, %v", removed, err)
	}
	asked = answers(t)
	key, err = loadDeployKey(secrets)
	info, statErr = os.Stat(path)
	if err != nil || statErr != nil || !matches(key) || *asked != 0 || info.Mode().Perm() != 0600 {
		t.Fatalf("load with no passphrase: %v, %v, asked %d times", err, statErr, *asked)
	}
	removed, err = removePassphrase(secrets)
	if err != nil || removed {
		t.Fatalf("remove again: removed %v, %v", removed, err)
	}
}

func TestProtectExistingKey(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	err := os.MkdirAll(filepath.Dir(deployKeyPath(secrets)), 0700)
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	path := deployKeyPath(secrets)
	err = os.WriteFile(path, seed, 0600)
	if err != nil {
		t.Fatal(err)
	}
	// A key without a passphrase loads without asking.
	asked := answers(t)
	plain, err := loadDeployKey(secrets)
	if err != nil || *asked != 0 {
		t.Fatalf("plain seed: %v, asked %d times", err, *asked)
	}

	answers(t, "one", "two")
	_, err = setPassphrase(secrets)
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatched passphrases: %v", err)
	}
	answers(t, "")
	_, err = setPassphrase(secrets)
	if err == nil {
		t.Fatal("accepted an empty passphrase")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, seed) {
		t.Fatalf("a refused passphrase changed the key file: %v", err)
	}

	answers(t, "a passphrase", "a passphrase")
	changed, err := setPassphrase(secrets)
	if err != nil || changed {
		t.Fatalf("protect: changed %v, %v", changed, err)
	}
	data, err = os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || !passphrase.IsSealed(data) || info.Mode().Perm() != 0600 {
		t.Fatalf("protected key file: sealed %v, %v, %v, %v", passphrase.IsSealed(data), info, err, statErr)
	}
	answers(t, "a passphrase")
	sealed, err := loadDeployKey(secrets)
	if err != nil || !sealed.Equal(plain) {
		t.Fatalf("the protected key is another key: %v", err)
	}

	// Anything else in the file is refused.
	err = os.WriteFile(path, []byte("not a key"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	delete(deployKeys, path)
	_, err = loadDeployKey(secrets)
	if err == nil {
		t.Fatal("loaded a file that is not a key")
	}
}
