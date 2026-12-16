package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
)

func TestFindAppUsesGhostConfig(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	nested := filepath.Join(app, "src", "server")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.Find(nested); err == nil {
		t.Error("expected an error before secrets/ghost.json exists")
	}
	_, makefile, err := initialize(app, false)
	if err != nil || !makefile || !config.Exists(filepath.Join(app, makefileName)) {
		t.Fatalf("initialize: makefile %t, %v", makefile, err)
	}
	dir, appConfig, err := config.Find(nested)
	if err != nil || dir != app || appConfig.Name != "app" {
		t.Errorf("config.Find = %q, %+v, %v; want %q", dir, appConfig, err, app)
	}
	if info, err := os.Stat(filepath.Join(app, "secrets", "ghost.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("ghost.json: %v, %v", info, err)
	}
}
