package fixture

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopySourceKeepsFolders(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	for name, data := range map[string]string{"main.go": "package main", "main_test.go": "package main", "db/migrate/1.sql": "CREATE", "secrets/local": "private"} {
		path := filepath.Join(from, name)
		err := os.MkdirAll(filepath.Dir(path), 0755)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(path, []byte(data), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := CopySource(to, from, "db/migrate/1.sql")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"main.go": true, "db/migrate/1.sql": true, "main_test.go": false, "secrets": true, "secrets/local": false} {
		_, err := os.Stat(filepath.Join(to, name))
		if (err == nil) != want {
			t.Fatalf("%s copied: %v, want %v", name, err == nil, want)
		}
	}
}

func TestWorkspaceKeepsOnlyLog(t *testing.T) {
	t.Chdir(t.TempDir())
	const path = "output/log/check.log"
	work, err := NewWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(work.Dir) || filepath.Base(filepath.Dir(work.Dir)) != "tmp" {
		t.Fatalf("unexpected workspace %s", work.Dir)
	}
	if _, err := work.Log.WriteString("test log"); err != nil {
		t.Fatal(err)
	}
	if err := work.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(work.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace after cleanup: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "test log" {
		t.Fatalf("saved log: %q, %v", data, err)
	}
}

func TestCopyDiskIsPrivateAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	source, disk := filepath.Join(dir, "image"), filepath.Join(dir, "copy")
	if err := os.WriteFile(source, []byte("boot"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := CopyDisk(disk, source); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(disk)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != DiskSize || info.Mode().Perm() != 0600 {
		t.Fatalf("copy: %d bytes, %v", info.Size(), info.Mode())
	}
	if err := CopyDisk(source, disk); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwriting source: %v", err)
	}
	if data, err := os.ReadFile(source); err != nil || string(data) != "boot" {
		t.Fatalf("source: %q, %v", data, err)
	}
}

func TestCopyCredentialsUsesOnlyDeployKeyAndSelectedList(t *testing.T) {
	config, to := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	for _, name := range []string{"ghost/deploy/key", "ghost/roots/private", "ghost/keys/operator.json", "selected.json"} {
		path := filepath.Join(config, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CopyCredentials(to, filepath.Join(config, "selected.json")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"deploy/key": "ghost/deploy/key", "keys/operator.json": "selected.json"} {
		data, err := os.ReadFile(filepath.Join(to, name))
		if err != nil || string(data) != want {
			t.Fatalf("%s: %q, %v", name, data, err)
		}
	}
	if _, err := os.Stat(filepath.Join(to, "roots")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected roots: %v", err)
	}
}
