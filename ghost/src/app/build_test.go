package app

import (
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
)

func TestBuild(t *testing.T) {
	dir, service := serviceFolder(t, filepath.Join(t.TempDir(), "secrets"), nil)
	err := runBuild(dir, service, true, false, false)
	if err != nil {
		t.Fatalf("build unsigned: %v", err)
	}
	err = runBuild(dir, service, false, false, true)
	if err == nil {
		t.Fatal("signed a release with no deploy key")
	}
	_, err = signing.Generate(service.Secrets)
	testutil.NoError(t, err)
	err = runBuild(dir, service, false, false, true)
	if err != nil {
		t.Fatalf("build signed: %v", err)
	}
	for _, name := range []string{appbuild.Binary, filepath.Join("bin", "manifest.json")} {
		if !config.Exists(filepath.Join(dir, name)) {
			t.Errorf("the build left no %s", name)
		}
	}
}
