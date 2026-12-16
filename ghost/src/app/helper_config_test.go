package app

import (
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
)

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
	app, err := appbuild.WithHealth(helper)
	if err != nil || app.Health.Path != "" || app.Health.Timeout == "" {
		t.Fatalf("a helper's health: %+v, %v", app.Health, err)
	}
	err = runEnrol("", helper, hosts.Options{}, enrolOptions{})
	if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "git is a helper") {
		t.Fatalf("enrol from a helper's folder: %v", err)
	}
}
