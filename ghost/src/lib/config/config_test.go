package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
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
		got, err := secretsDir(app, App{Secrets: test.secrets})
		if err != nil || got != test.want {
			t.Errorf("%s: secretsDir = %q, %v; want %q", name, got, err, test.want)
		}
	}

}

func TestFind(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	app := filepath.Join(root, "app")
	nested := filepath.Join(app, "src", "server")
	err := os.MkdirAll(filepath.Join(app, "secrets"), 0700)
	testutil.NoError(t, err)
	err = os.MkdirAll(nested, 0755)
	testutil.NoError(t, err)
	err = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644)
	testutil.NoError(t, err)
	_, _, err = Find(nested)
	if err == nil {
		t.Error("found an app before secrets/ghost.json exists")
	}
	ghost := `{"schema": 1, "name": "app", "health": {"path": "/health", "timeout": "15s"}}`
	err = os.WriteFile(filepath.Join(app, FileName), []byte(ghost), 0600)
	testutil.NoError(t, err)
	dir, found, err := Find(nested)
	if err != nil || dir != app || found.Name != "app" {
		t.Fatalf("Find = %q, %+v, %v; want %q", dir, found, err, app)
	}
	if found.Secrets == "" {
		t.Error("Find gave no secrets folder")
	}
}
