package config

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
		got, err := SecretsDir(app, App{Secrets: test.secrets})
		if err != nil || got != test.want {
			t.Errorf("%s: secretsDir = %q, %v; want %q", name, got, err, test.want)
		}
	}

}
