package githubtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

func TestGitHub(t *testing.T) {
	hub := New()
	hub.Builds["r2026.12.6"] = map[string][]byte{"bzImage": []byte("kernel"), "ghost-linux-amd64": []byte("ghost")}

	dir := t.TempDir()
	err := hub.CIRelease("r2026.12.6", "abc", dir)
	testutil.NoError(t, err)
	kernel, err := os.ReadFile(filepath.Join(dir, "release", "bzImage"))
	if err != nil || string(kernel) != "kernel" {
		t.Fatalf("CI's kernel: %q, %v", kernel, err)
	}
	log, err := os.ReadFile(filepath.Join(dir, "log", "release-hashes.log"))
	if err != nil || strings.Count(string(log), "\n") != 2 || !strings.Contains(string(log), "  bzImage\n") {
		t.Fatalf("CI's log: %q, %v", log, err)
	}
	err = hub.CIRelease("r2026.12.7", "def", dir)
	if err == nil {
		t.Error("CI built a tag it has no build of")
	}

	path := filepath.Join(dir, "release", "bzImage")
	err = hub.Publish("r2026.12.6", []string{path}, false)
	testutil.NoError(t, err)
	err = hub.Publish("r2026.12.6", []string{path}, false)
	if err == nil {
		t.Error("published a file twice without replace")
	}
	err = hub.Publish("r2026.12.6", []string{path}, true)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}

	out := t.TempDir()
	found, err := hub.Download("r2026.12.6", "bzImage", out)
	if err != nil || !found {
		t.Fatalf("download: %t, %v", found, err)
	}
	data, err := os.ReadFile(filepath.Join(out, "bzImage"))
	if err != nil || string(data) != "kernel" {
		t.Errorf("downloaded %q, %v", data, err)
	}
	for _, missing := range [][2]string{{"r2026.12.6", "initramfs-node.cpio.gz"}, {"r2026.12.7", "bzImage"}} {
		found, err = hub.Download(missing[0], missing[1], out)
		if err != nil || found {
			t.Errorf("download %s of %s: %t, %v", missing[1], missing[0], found, err)
		}
	}
}
