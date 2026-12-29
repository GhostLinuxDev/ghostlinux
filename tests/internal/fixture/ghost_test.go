package fixture

import (
	"slices"
	"testing"
)

func TestCommandLineHidesClaimCode(t *testing.T) {
	args := []string{"enrol", "--code", "first", "--host", "test", "--code=second"}
	if got := commandLine(args); got != "enrol --code [redacted] --host test --code=[redacted]" {
		t.Fatalf("logged command: %q", got)
	}
	if args[2] != "first" || args[5] != "--code=second" {
		t.Fatal("logging changed the CLI arguments")
	}
}

func TestIsolatedEnv(t *testing.T) {
	parent := []string{
		"PATH=/bin", "XDG_CONFIG_HOME=/operator", "GHOST_PASSPHRASE=personal",
		"GHOST_ROOT_PASSPHRASE=personal", "GHOST_NEW_ROOT_PASSPHRASE=personal",
		"NODE_LIST=/operator/list", "MAKEFLAGS=NODE_LIST=/operator/list", "MAKEOVERRIDES=images", "GOWORK=/other/go.work",
	}
	before := slices.Clone(parent)
	got := IsolatedEnv(parent, "/check/config")
	want := []string{"PATH=/bin", "XDG_CONFIG_HOME=/check/config", "GOWORK=off", "GHOST_NO_KEYCHAIN=1"}
	if !slices.Equal(got, want) || !slices.Equal(parent, before) {
		t.Fatalf("local environment %q, parent %q", got, parent)
	}
}
