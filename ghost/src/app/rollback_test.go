package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

func TestRollback(t *testing.T) {
	t.Run("a host", func(t *testing.T) {
		n := enrolledNode(t)
		testutil.NoError(t, os.WriteFile(filepath.Join(n.dir, makefileName), []byte("ghost-build:\n\tmkdir -p bin\n\tcp demo.elf bin/app\n"), 0644))
		for _, tag := range []string{"first", "second"} {
			testutil.NoError(t, os.WriteFile(filepath.Join(n.dir, "demo.elf"), testutil.Executable(t, false, tag), 0644))
			err := runDeploy(n.dir, n.app, n.options, deployOptions{})
			if err != nil {
				t.Fatalf("deploy %s: %v", tag, err)
			}
		}
		none := n.options
		none.Timeout = 0
		err := runRollback(n.dir, n.app, none, "")
		if exit.Code(err) != exit.CodeUsage {
			t.Fatalf("rollback with no timeout: %v", err)
		}
		err = runRollback(n.dir, n.app, n.options, strings.Repeat("f", 12))
		if err == nil {
			t.Fatal("rolled back to a release the host does not keep")
		}
		err = runRollback(n.dir, n.app, n.options, "")
		if err != nil {
			t.Fatalf("rollback: %v", err)
		}
	})
}
