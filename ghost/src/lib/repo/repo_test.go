package repo

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

func TestModule(t *testing.T) {
	dir := t.TempDir()
	if Module(dir) != "" {
		t.Error("found a module with no go.mod")
	}
	err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("// The demo.\nmodule \"example.com/demo\"\n\ngo 1.26\n"), 0644)
	testutil.NoError(t, err)
	module := Module(dir)
	if module != "example.com/demo" {
		t.Errorf("Module = %q", module)
	}
}
