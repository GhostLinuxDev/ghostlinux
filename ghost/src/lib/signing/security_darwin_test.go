package signing

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
)

func TestDeployKeychain(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	_, err := Generate(secrets)
	testutil.NoError(t, err)
	phrase := "  têst '$\"\\; -w  "
	var saved, id string
	calls := 0
	var failDelete bool
	original := store
	t.Cleanup(func() { store = original })
	store = macKeychain{func(input string, args ...string) ([]byte, error) {
		calls++
		switch args[0] {
		case "-i":
			fields := strings.Fields(input)
			if len(args) != 1 || len(fields) != 8 || !slices.Equal(fields[:4], []string{"add-generic-password", "-s", "ghost.deploy", "-a"}) || !slices.Equal(fields[5:7], []string{"-U", "-w"}) || fields[7] != base64.StdEncoding.EncodeToString([]byte(phrase)) {
				t.Fatal("unexpected save command")
			}
			id, saved = fields[4], fields[7]
		case "find-generic-password":
			if !slices.Equal(args[1:], []string{"-s", "ghost.deploy", "-a", id, "-w"}) || input != "" {
				t.Fatal("unexpected lookup")
			}
			return []byte(saved + "\n"), nil
		case "delete-generic-password":
			if !slices.Equal(args[1:], []string{"-s", "ghost.deploy", "-a", id}) || input != "" {
				t.Fatal("unexpected deletion")
			}
			if failDelete {
				return nil, errors.New("denied")
			}
			saved = ""
		default:
			t.Fatal("unexpected invocation")
		}
		return nil, nil
	}}
	t.Setenv("GHOST_NO_KEYCHAIN", "")
	if Remember(secrets) == nil || calls != 0 {
		t.Fatal("accepted an unencrypted key")
	}
	answers(t, phrase, phrase)
	_, err = SetPassphrase(secrets)
	testutil.NoError(t, err)
	sealed, err := os.ReadFile(Path(secrets))
	testutil.NoError(t, err)
	answers(t, "wrong")
	if !errors.Is(Remember(secrets), passphrase.ErrWrong) || calls != 0 {
		t.Fatal("saved unverified passphrase")
	}
	answers(t, phrase)
	testutil.NoError(t, Remember(secrets))
	if calls != 1 || id != account(sealed) {
		t.Fatal("missing saved entry")
	}
	t.Setenv(Passphrase.Variable, "bad override")
	if _, err := Load(secrets); !errors.Is(err, passphrase.ErrWrong) || calls != 1 {
		t.Fatal("environment did not take precedence")
	}
	asked := answers(t)
	_, err = Load(secrets)
	testutil.NoError(t, err)
	if *asked != 0 || calls != 2 {
		t.Fatal("expected automatic unlock")
	}
	delete(opened, Path(secrets))
	saved = "c3RhbGU="
	asked = answers(t, phrase)
	_, err = Load(secrets)
	testutil.NoError(t, err)
	if *asked != 1 {
		t.Fatal("expected terminal fallback")
	}
	testutil.NoError(t, Forget(secrets))
	after, err := os.ReadFile(Path(secrets))
	testutil.NoError(t, err)
	if saved != "" || !bytes.Equal(sealed, after) {
		t.Fatal("forget should delete only the saved copy")
	}
	answers(t, phrase)
	testutil.NoError(t, Remember(secrets))
	failDelete = true
	if _, err := RemovePassphrase(secrets); err == nil {
		t.Fatal("ignored deletion failure")
	}
	failDelete = false
	answers(t, "next", "next")
	_, err = SetPassphrase(secrets)
	testutil.NoError(t, err)
	if saved != "" {
		t.Fatal("left an obsolete passphrase")
	}
}

func TestSecurityMissing(t *testing.T) {
	err := exec.Command("/bin/sh", "-c", "exit 44").Run()
	k := macKeychain{func(string, ...string) ([]byte, error) { return nil, err }}
	if s, e := k.get(nil); s != "" || e != nil {
		t.Fatal("missing entry should allow terminal fallback")
	}
	testutil.NoError(t, k.delete(nil))
	if k.save(nil, "test") == nil {
		t.Fatal("save error ignored")
	}
}
