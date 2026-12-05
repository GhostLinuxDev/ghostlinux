package app

import (
	"os"
	"path/filepath"
	"strings"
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

	// Credentials left in gohost/secrets at the module root stop ghost, with
	// the command that moves them. Other files there do not.
	old := filepath.Join(root, "gohost", "secrets")
	if err := os.MkdirAll(old, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, ".DS_Store"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := secretsDir(app, appConfig{}); err != nil {
		t.Errorf("secretsDir with no credentials left behind: %v", err)
	}
	if err := os.Mkdir(filepath.Join(old, "deploy"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err := secretsDir(app, appConfig{})
	if err == nil || !strings.Contains(err.Error(), "mv "+filepath.Join(old, "deploy")+" "+filepath.Join(config, "ghost")) {
		t.Errorf("secretsDir with a deploy folder left behind = %v; want the command that moves it", err)
	}
	// A secrets setting is used as it is.
	got, err := secretsDir(app, appConfig{Secrets: "/opt/keys"})
	if err != nil || got != "/opt/keys" {
		t.Errorf("secretsDir with a setting and old credentials = %q, %v", got, err)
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
	if _, err := initialize(app, false); err != nil {
		t.Fatal(err)
	}
	dir, config, err := findApp(nested)
	if err != nil || dir != app || config.Name != "app" {
		t.Errorf("findApp = %q, %+v, %v; want %q", dir, config, err, app)
	}
	if info, err := os.Stat(filepath.Join(app, "secrets", "ghost.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("ghost.json: %v, %v", info, err)
	}
}
