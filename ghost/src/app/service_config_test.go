package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadServiceConfig(t *testing.T) {
	dir := t.TempDir()
	_, found, err := readServiceConfig(dir)
	if err != nil || found {
		t.Fatalf("no config file: found %v, error %v", found, err)
	}
	err = os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, serviceConfigName)
	err = os.WriteFile(path, []byte("API_KEY=secret\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readServiceConfig(dir)
	if exitCode(err) != 3 {
		t.Fatalf("a config other users can read: %v", err)
	}
	err = os.Chmod(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	data, found, err := readServiceConfig(dir)
	if err != nil || !found || string(data) != "API_KEY=secret\n" {
		t.Fatalf("private config: %q, found %v, error %v", data, found, err)
	}
	// The folder must be private too.
	err = os.Chmod(filepath.Dir(path), 0755)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readServiceConfig(dir)
	if exitCode(err) != 3 {
		t.Fatalf("a config in a folder other users can read: %v", err)
	}
	err = os.Chmod(filepath.Dir(path), 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(path, make([]byte, maxServiceConfig+1), 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readServiceConfig(dir)
	if exitCode(err) != 2 {
		t.Fatalf("an oversized config: %v", err)
	}
}

// A config under its old name stops a deploy, with or without one under the
// new name, rather than the app being sent an empty config.
func TestReadServiceConfigRefusesTheOldName(t *testing.T) {
	dir := t.TempDir()
	err := os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, oldServiceConfigName), []byte("API_KEY=secret\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readServiceConfig(dir)
	if exitCode(err) != 3 {
		t.Fatalf("a config under its old name: %v", err)
	}
	err = os.WriteFile(filepath.Join(dir, serviceConfigName), []byte("API_KEY=secret\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readServiceConfig(dir)
	if exitCode(err) != 3 {
		t.Fatalf("a config under both names: %v", err)
	}
}

// exitCode returns the exit code a command error carries, or 0.
func exitCode(err error) int {
	failure, ok := err.(commandError)
	if !ok {
		return 0
	}
	return failure.code
}
