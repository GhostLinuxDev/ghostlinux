package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

func TestStatus(t *testing.T) {
	t.Run("a host", func(t *testing.T) {
		n := enrolledNode(t)
		err := runStatus(n.dir, n.app, n.options)
		if err != nil {
			t.Fatalf("status as JSON: %v", err)
		}
		text := n.options
		text.JSON, text.Verbose = false, false
		err = runStatus(n.dir, n.app, text)
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		text.Verbose = true
		err = runStatus(n.dir, n.app, text)
		if err != nil {
			t.Fatalf("full status: %v", err)
		}
		text.Timeout = 0
		err = runStatus(n.dir, n.app, text)
		if exit.Code(err) != exit.CodeUsage {
			t.Fatalf("status with no timeout: %v", err)
		}
		text.Timeout, text.Host = time.Second, "nowhere"
		err = runStatus(n.dir, n.app, text)
		if err == nil {
			t.Fatal("status of a host not in ghost.json")
		}
	})
	t.Run("local build", func(t *testing.T) {
		dir := t.TempDir()
		local, err := appbuild.LocalBuild(dir, nodeclient.Status{})
		testutil.NoError(t, err)
		if local != "" {
			t.Fatalf("no manifest gave %q", local)
		}
		err = os.MkdirAll(filepath.Join(dir, "bin"), 0755)
		testutil.NoError(t, err)
		err = os.WriteFile(filepath.Join(dir, "bin", "manifest.json"), []byte(`{"sha256":"abc"}`), 0644)
		testutil.NoError(t, err)
		local, err = appbuild.LocalBuild(dir, nodeclient.Status{})
		testutil.NoError(t, err)
		if local != "abc" {
			t.Fatalf("got %q, want abc", local)
		}
	})
}
