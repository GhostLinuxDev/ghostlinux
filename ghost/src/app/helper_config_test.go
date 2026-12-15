package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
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
	err = os.WriteFile(filepath.Join(dir, config.FileName), []byte(content), 0600)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// A helper is deployed as a service is: to a store of its own, with no
// config and none of the node's settings.
func TestHelperIsBackground(t *testing.T) {
	helper := config.App{Name: "git", Kind: config.KindHelper}
	if !helper.Background() || helper.What() != "helper" {
		t.Fatalf("helper: background %t, %q", helper.Background(), helper.What())
	}
	app := config.App{Name: "demo", Helpers: []string{"git"}}
	if app.Background() {
		t.Fatal("an app that lists helpers is still the node's app")
	}
	app, err := withHealth(helper)
	if err != nil || app.Health.Path != "" || app.Health.Timeout == "" {
		t.Fatalf("a helper's health: %+v, %v", app.Health, err)
	}
	err = enrol("", helper, deployOptions{}, enrolOptions{})
	if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "git is a helper") {
		t.Fatalf("enrol from a helper's folder: %v", err)
	}
}
