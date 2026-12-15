package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// writeGhostConfig makes an app folder holding ghost.json with content.
func writeGhostConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	err := os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, configName), []byte(content), 0600)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestHelperConfig(t *testing.T) {
	for _, test := range []struct {
		name, config, wantErr string
	}{
		{"a helper", `{"schema":1,"name":"git","kind":"helper"}`, ""},
		{"an app that lists helpers", `{"schema":1,"name":"demo","helpers":["git","other-tool"]}`, ""},
		{"an unknown kind", `{"schema":1,"name":"git","kind":"tool"}`, "kind must be"},
		{"a helper with a health path", `{"schema":1,"name":"git","kind":"helper","health":{"path":"/health"}}`, "no health path"},
		{"a helper that lists helpers", `{"schema":1,"name":"git","kind":"helper","helpers":["other"]}`, "only the node's app"},
		{"a service that lists helpers", `{"schema":1,"name":"agent","kind":"service","helpers":["git"]}`, "only the node's app"},
		{"a helper listed twice", `{"schema":1,"name":"demo","helpers":["git","git"]}`, "each listed once"},
		{"a helper named as a path", `{"schema":1,"name":"demo","helpers":["../git"]}`, "names of helpers"},
		{"too many helpers", `{"schema":1,"name":"demo","helpers":["a","b","c","d","e","f","g","h","i"]}`, "at most 8"},
	} {
		dir := writeGhostConfig(t, test.config)
		_, config, err := findApp(dir)
		if test.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: %v, want an error holding %q (%+v)", test.name, err, test.wantErr, config)
		}
	}
}

// A helper is deployed as a service is: to a store of its own, with no
// config and none of the node's settings.
func TestHelperIsBackground(t *testing.T) {
	helper := appConfig{Name: "git", Kind: kindHelper}
	if !helper.background() || helper.what() != "helper" {
		t.Fatalf("helper: background %t, %q", helper.background(), helper.what())
	}
	app := appConfig{Name: "demo", Helpers: []string{"git"}}
	if app.background() {
		t.Fatal("an app that lists helpers is still the node's app")
	}
	config, err := withHealth(helper)
	if err != nil || config.Health.Path != "" || config.Health.Timeout == "" {
		t.Fatalf("a helper's health: %+v, %v", config.Health, err)
	}
	err = enrol("", helper, deployOptions{}, enrolOptions{})
	if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "git is a helper") {
		t.Fatalf("enrol from a helper's folder: %v", err)
	}
}
