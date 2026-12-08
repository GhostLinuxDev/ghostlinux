package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMakefilePins(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", pinsFile))
	if err != nil {
		t.Fatal(err)
	}
	versions := versionPin.FindAllSubmatch(source, -1)
	hashes := checksumPin.FindAllSubmatch(source, -1)
	if len(versions) != 1 || len(hashes) != 1 {
		t.Fatalf("found %d LINUX_VERSION and %d LINUX_SHA256 pins, want one of each", len(versions), len(hashes))
	}
	if !versionPattern.Match(versions[0][1]) || !hashPattern.Match(hashes[0][1]) {
		t.Errorf("invalid pins: %q %q", versions[0][1], hashes[0][1])
	}
}

func TestVerifyCachedArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("output", 0755); err != nil {
		t.Fatal(err)
	}
	const name = "linux-0.0.1.tar.xz"
	data := []byte("not really a kernel")
	if err := os.WriteFile(filepath.Join("output", name), data, 0644); err != nil {
		t.Fatal(err)
	}
	// A cached archive is checked locally, so no download URL is needed.
	good := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := verifyArchive(context.Background(), "", name, good, t.TempDir()); err != nil {
		t.Errorf("matching checksum: %v", err)
	}
	bad := fmt.Sprintf("%x", sha256.Sum256([]byte("other")))
	if err := verifyArchive(context.Background(), "", name, bad, t.TempDir()); err == nil {
		t.Error("mismatched checksum: expected an error")
	}
}

// gitRepo makes a repository in a new working folder with the pins and the
// expected options committed.
func gitRepo(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "Test")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Test")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")
	err := os.MkdirAll(filepath.Dir(expectedFile), 0755)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, pinsFile, "LINUX_VERSION ?= 7.3.7\n")
	writeFile(t, expectedFile, "CONFIG_A=y\n")
	writeFile(t, "other.txt", "one\n")
	git(t, "init", "--quiet")
	git(t, "add", ".")
	git(t, "commit", "--quiet", "--message", "First")
}

func writeFile(t *testing.T, name, content string) {
	t.Helper()
	err := os.WriteFile(name, []byte(content), 0644)
	if err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, args ...string) string {
	t.Helper()
	output, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

func TestCommitAndTag(t *testing.T) {
	gitRepo(t)
	ctx := context.Background()
	// Accepting a difference in the expected options leaves that file changed.
	writeFile(t, expectedFile, "CONFIG_A=y\nCONFIG_B=y\n")
	err := checkCommittable(ctx, "7.3.8")
	if err != nil {
		t.Fatalf("changed expected options: %v", err)
	}
	writeFile(t, pinsFile, "LINUX_VERSION ?= 7.3.8\n")
	// Other staged work stays out of the upgrade's commit.
	writeFile(t, "other.txt", "two\n")
	git(t, "add", "other.txt")
	tag, err := commitAndTag(ctx, "7.3.8", "abc")
	if err != nil {
		t.Fatal(err)
	}
	if tag != "kernel_7.3.8" {
		t.Errorf("tag %q", tag)
	}
	if got := git(t, "rev-parse", "kernel_7.3.8^{commit}"); got != git(t, "rev-parse", "HEAD") {
		t.Error("the tag is not on the new commit")
	}
	if got := git(t, "show", "--no-patch", "--format=%s", "HEAD"); got != "Upgrade the kernel to Linux 7.3.8" {
		t.Errorf("commit message %q", got)
	}
	if got := git(t, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"); got != pinsFile+"\n"+expectedFile {
		t.Errorf("committed files %q", got)
	}
	if got := git(t, "diff", "--cached", "--name-only"); got != "other.txt" {
		t.Errorf("staged after the commit: %q", got)
	}
	if got := git(t, "tag", "--list", "--format=%(contents:subject)", "kernel_7.3.8"); got != "Linux 7.3.8, sha256 abc" {
		t.Errorf("tag message %q", got)
	}
	err = checkCommittable(ctx, "7.3.8")
	if err == nil {
		t.Error("an existing tag: expected an error")
	}
}

func TestCheckCommittableChangedPins(t *testing.T) {
	gitRepo(t)
	writeFile(t, pinsFile, "LINUX_VERSION ?= 7.3.7\nOTHER = 1\n")
	err := checkCommittable(context.Background(), "7.3.8")
	if err == nil {
		t.Error("uncommitted pins file: expected an error")
	}
}
