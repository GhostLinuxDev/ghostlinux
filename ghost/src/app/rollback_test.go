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
		err := os.WriteFile(filepath.Join(n.dir, makefileName), []byte("ghost-build:\n\tmkdir -p bin\n\tcp demo.elf bin/app\n"), 0644)
		testutil.NoError(t, err)
		for _, tag := range []string{"first", "second"} {
			err = os.WriteFile(filepath.Join(n.dir, "demo.elf"), testutil.Executable(t, false, tag), 0644)
			testutil.NoError(t, err)
			err = runDeploy(n.dir, n.app, n.options, deployOptions{})
			if err != nil {
				t.Fatalf("deploy %s: %v", tag, err)
			}
		}
		none := n.options
		none.Timeout = 0
		err = runRollback(n.dir, n.app, none, "")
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
	// A release prefix must be hex and at least as long as ghost status shows.
	t.Run("release prefix", func(t *testing.T) {
		for _, good := range []string{"a6df76c7f99a", "A6DF76C7F99A2", strings.Repeat("a", 64)} {
			err := checkReleasePrefix(good)
			if err != nil {
				t.Errorf("%q was refused: %v", good, err)
			}
		}
		for _, bad := range []string{"", "a", "a6df76c7f99", "a6df76c7f99g", "a6df76c7f99a-", strings.Repeat("a", 65)} {
			err := checkReleasePrefix(bad)
			if err == nil {
				t.Errorf("%q was accepted", bad)
			}
		}
	})
	// A prefix picks the one release it begins, and refuses none or several.
	t.Run("match release", func(t *testing.T) {
		first := "a6df76c7f99a" + strings.Repeat("1", 52)
		second := "a6df76c7f99a" + strings.Repeat("2", 52)
		other := "594b13cc4cc0" + strings.Repeat("3", 52)
		ids := []string{first, second, other}

		got, err := matchRelease(ids, "594b13cc4cc0")
		if err != nil || got != other {
			t.Errorf("matchRelease(594b13cc4cc0) = %q, %v", got, err)
		}
		got, err = matchRelease(ids, first[:13])
		if err != nil || got != first {
			t.Errorf("matchRelease(%s) = %q, %v", first[:13], got, err)
		}
		_, err = matchRelease(ids, "a6df76c7f99a")
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Errorf("a prefix of two releases gave %v", err)
		}
		_, err = matchRelease(ids, "ffffffffffff")
		if err == nil || !strings.Contains(err.Error(), "no release") {
			t.Errorf("a prefix of no release gave %v", err)
		}
	})
}
