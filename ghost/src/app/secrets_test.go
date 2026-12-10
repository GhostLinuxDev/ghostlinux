package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretsDir(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	if err := os.Mkdir(app, 0755); err != nil {
		t.Fatal(err)
	}

	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		secrets, want string
	}{
		"default":  {"", filepath.Join(config, "ghost")},
		"relative": {"../keys", filepath.Join(root, "keys")},
		"absolute": {"/opt/keys", "/opt/keys"},
	} {
		got, err := secretsDir(app, appConfig{Secrets: test.secrets})
		if err != nil || got != test.want {
			t.Errorf("%s: secretsDir = %q, %v; want %q", name, got, err, test.want)
		}
	}

}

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
	if _, _, err := findApp(nested); err == nil {
		t.Error("expected an error before secrets/ghost.json exists")
	}
	_, makefile, err := initialize(app, false)
	if err != nil || !makefile || !exists(filepath.Join(app, makefileName)) {
		t.Fatalf("initialize: makefile %t, %v", makefile, err)
	}
	dir, config, err := findApp(nested)
	if err != nil || dir != app || config.Name != "app" {
		t.Errorf("findApp = %q, %+v, %v; want %q", dir, config, err, app)
	}
	if info, err := os.Stat(filepath.Join(app, "secrets", "ghost.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("ghost.json: %v, %v", info, err)
	}
}
