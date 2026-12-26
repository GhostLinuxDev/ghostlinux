package github

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

// fakeGH puts a gh on the path that writes each command it is given to a
// file, a line each, prints output for gh run list, and fails as fail says
// for the commands that start with its keys. It returns the file.
func fakeGH(t *testing.T, runs string, fail map[string]string) string {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + calls + "\n"
	for prefix, message := range fail {
		script += "case \"$*\" in \"" + prefix + "\"*) echo '" + message + "' >&2; exit 1;; esac\n"
	}
	script += "case \"$1 $2\" in \"run list\") echo '" + runs + "';; esac\n"
	script += "case \"$1 $2\" in \"release download\") touch \"$7/$5\";; esac\n"
	err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0755)
	testutil.NoError(t, err)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return calls
}

func readCalls(t *testing.T, calls string) []string {
	t.Helper()
	data, err := os.ReadFile(calls)
	testutil.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestReleases(t *testing.T) {
	runs := `[{"databaseId": 7, "headSha": "other", "status": "completed", "conclusion": "success"},
		{"databaseId": 8, "headSha": "abc", "status": "completed", "conclusion": "failure"},
		{"databaseId": 9, "headSha": "abc", "status": "completed", "conclusion": "success"}]`
	calls := fakeGH(t, strings.ReplaceAll(runs, "\n", ""), map[string]string{"release view": "release not found"})
	hub := Releases{Repo: Project}

	dir := t.TempDir()
	err := hub.CIRelease("r2026.12.6", "abc", dir)
	testutil.NoError(t, err)
	err = hub.CIRelease("r2026.12.6", "def", dir)
	if err == nil || !strings.Contains(err.Error(), "no successful") {
		t.Errorf("a commit CI never built: %v", err)
	}
	found, err := hub.Download("r2026.12.6", "bzImage", dir)
	if err != nil || !found {
		t.Errorf("download: %t, %v", found, err)
	}
	err = hub.Publish("r2026.12.6", []string{"bzImage"}, true)
	testutil.NoError(t, err)

	want := []string{
		"run list --workflow release-hashes.yml --branch r2026.12.6",
		"run download 9 --name release-r2026.12.6 --dir " + dir,
		"run list --workflow release-hashes.yml --branch r2026.12.6",
		"release download r2026.12.6 --pattern bzImage --dir " + dir + " --clobber",
		"release view r2026.12.6",
		"release create r2026.12.6 --title r2026.12.6 --verify-tag",
		"release upload r2026.12.6 bzImage --clobber",
	}
	got := readCalls(t, calls)
	if len(got) != len(want) {
		t.Fatalf("gh ran %d commands, want %d: %q", len(got), len(want), got)
	}
	for i, call := range got {
		if !strings.HasPrefix(call, want[i]) || !strings.HasSuffix(call, "--repo "+Project) {
			t.Errorf("command %d: %q, want %q ... --repo %s", i+1, call, want[i], Project)
		}
	}
}

func TestReleasesNeedGH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := Releases{}.Download("r2026.12.6", "bzImage", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "needs gh") {
		t.Errorf("with no gh: %v", err)
	}
}
