package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

func TestReadService(t *testing.T) {
	dir := t.TempDir()
	_, found, err := ReadService(dir)
	if err != nil || found {
		t.Fatalf("no config file: found %v, error %v", found, err)
	}
	testutil.NoError(t, os.Mkdir(filepath.Join(dir, "secrets"), 0700))
	path := filepath.Join(dir, serviceFileName)
	testutil.NoError(t, os.WriteFile(path, []byte("API_KEY=secret\n"), 0644))
	_, _, err = ReadService(dir)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("a config other users can read: %v", err)
	}
	testutil.NoError(t, os.Chmod(path, 0600))
	data, found, err := ReadService(dir)
	if err != nil || !found || string(data) != "API_KEY=secret\n" {
		t.Fatalf("private config: %q, found %v, error %v", data, found, err)
	}
	// The folder must be private too.
	testutil.NoError(t, os.Chmod(filepath.Dir(path), 0755))
	_, _, err = ReadService(dir)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("a config in a folder other users can read: %v", err)
	}
	testutil.NoError(t, os.Chmod(filepath.Dir(path), 0700))
	testutil.NoError(t, os.WriteFile(path, make([]byte, maxServiceConfig+1), 0600))
	_, _, err = ReadService(dir)
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("an oversized config: %v", err)
	}
}

// A config under its old name stops a deploy, with or without one under the
// new name, rather than the app being sent an empty config.
func TestReadServiceRefusesTheOldName(t *testing.T) {
	dir := t.TempDir()
	testutil.NoError(t, os.Mkdir(filepath.Join(dir, "secrets"), 0700))
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, oldServiceFileName), []byte("API_KEY=secret\n"), 0600))
	_, _, err := ReadService(dir)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("a config under its old name: %v", err)
	}
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, serviceFileName), []byte("API_KEY=secret\n"), 0600))
	_, _, err = ReadService(dir)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("a config under both names: %v", err)
	}
}
