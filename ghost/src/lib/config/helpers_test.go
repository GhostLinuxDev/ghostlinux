package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

// writeGhostConfig makes an app folder holding ghost.json with content.
func writeGhostConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	err := os.Mkdir(filepath.Join(dir, "secrets"), 0700)
	testutil.NoError(t, err)
	err = os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0600)
	testutil.NoError(t, err)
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
		_, app, err := Find(dir)
		if test.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: %v, want an error holding %q (%+v)", test.name, err, test.wantErr, app)
		}
	}
}
