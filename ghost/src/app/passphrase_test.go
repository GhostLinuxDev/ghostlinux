package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
)

func TestPassphrase(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	_, err := signing.Generate(secrets)
	testutil.NoError(t, err)
	sealed := func() bool {
		t.Helper()
		data, err := os.ReadFile(signing.Path(secrets))
		testutil.NoError(t, err)
		return passphrase.IsSealed(data)
	}
	answers(t, "first", "different")
	err = runPassphrase(secrets, false)
	if err == nil || sealed() {
		t.Fatalf("set a passphrase that was not repeated: %v", err)
	}
	answers(t, "first", "first")
	err = runPassphrase(secrets, false)
	if err != nil || !sealed() {
		t.Fatalf("set: %v", err)
	}
	answers(t, "first", "second", "second")
	err = runPassphrase(secrets, false)
	if err != nil || !sealed() {
		t.Fatalf("change: %v", err)
	}
	answers(t, "first", "first", "first")
	err = runPassphrase(secrets, true)
	if err == nil || !sealed() {
		t.Fatalf("removed the passphrase given the old one: %v", err)
	}
	answers(t, "second")
	err = runPassphrase(secrets, true)
	if err != nil || sealed() {
		t.Fatalf("remove: %v", err)
	}
	err = runPassphrase(secrets, true)
	if err != nil {
		t.Fatalf("remove again: %v", err)
	}
}
