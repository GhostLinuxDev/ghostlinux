package appbuild

import (
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// Signing needs the deploy key.
func TestAuthorizeNeedsKey(t *testing.T) {
	app := config.App{Name: "demo", Secrets: filepath.Join(t.TempDir(), "missing"), Health: config.Health{Path: "/health", Timeout: "15s"}}
	_, err := Authorize(app, "production", "one-time value", "v1", nil)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("signing without a key: %v", err)
	}
}
