package systemrelease

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

func TestBuiltFile(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "apps", "demo")
	testutil.NoError(t, os.MkdirAll(app, 0755))
	_, err := BuiltFile(app, filepath.Join("output", "initramfs-node.cpio.gz"))
	if err == nil {
		t.Error("found a boot file with no go.mod above the app")
	}
	testutil.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644))
	path, err := BuiltFile(app, filepath.Join("output", "initramfs-node.cpio.gz"))
	if err != nil || path != filepath.Join(root, "output", "initramfs-node.cpio.gz") {
		t.Fatalf("boot file: %s, %v", path, err)
	}
	path, err = BuiltFile(app, filepath.Join("output", "bzImage"))
	if err != nil || path != filepath.Join(root, "output", "bzImage") {
		t.Fatalf("kernel: %s, %v", path, err)
	}
}
