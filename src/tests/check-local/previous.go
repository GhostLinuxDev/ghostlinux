// The previous-release check uses the same operator, checkout snapshot and
// cleanup as check-local. Only the boot disk comes from the release tag.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// Pick by release number, not by tag date or lexicographic order.
func chooseRelease(tags, requested string) (string, error) {
	var newest release.Version
	for tag := range strings.FieldsSeq(tags) {
		if requested != "" && requested != tag {
			continue
		}
		v, err := release.ParseVersion(strings.TrimPrefix(tag, "r"))
		if err == nil && v.Tag() == tag && v.Compare(newest) > 0 {
			newest = v
		}
	}
	if newest.IsZero() {
		if requested != "" {
			return "", fmt.Errorf("no GoHost release tag %q reachable from HEAD. Check PREVIOUS_RELEASE and the local tags", requested)
		}
		return "", errors.New("no local GoHost release tags reachable from HEAD. Fetch the release tags and history before running make check-previous")
	}
	return newest.Tag(), nil
}

func previousTag(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "tag", "--merged", "HEAD", "--list", "r[0-9]*")
	cmd.Stderr = os.Stderr
	tags, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("list release tags: %w", err)
	}
	return chooseRelease(string(tags), os.Getenv("PREVIOUS_RELEASE"))
}

func checkPrevious(ctx context.Context, work *fixture.Workspace, env []string, list, tag string) error {
	fmt.Fprintf(io.MultiWriter(os.Stdout, work.Log), "Checking the upgrade from %s to the working tree.\n", tag)
	run := func(dir, tool string, args ...string) error {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Dir, cmd.Env = dir, env
		cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, work.Log), io.MultiWriter(os.Stderr, work.Log)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s in %s: %w", tool, dir, err)
		}
		return nil
	}
	old := filepath.Join(work.Dir, "previous")
	if err := os.Mkdir(old, 0700); err != nil {
		return err
	}
	archive := filepath.Join(work.Dir, "previous.tar")
	if err := run(".", "git", "archive", "--output="+archive, "refs/tags/"+tag, "--", "Makefile", "go.mod", "go.sum", "apps/canary", "src", "ghost", "gohost"); err != nil {
		return err
	}
	if err := run(old, "tar", "-xf", archive); err != nil {
		return err
	}

	// Build the actual candidate boot pair. The earlier tree can reuse
	// its kernel only if that tree's build verifies the same cache key.
	if err := run(work.Dir, "make", "--silent", "build", "NODE_RELEASE=", "NODE_LIST="+list); err != nil {
		return err
	}
	if err := copyKernel(work.Dir, old); err != nil {
		return err
	}
	if err := run(old, "make", "--silent", "-j1", "image", "qemu-images", "NODE_RELEASE="+tag, "NODE_LIST="+list); err != nil {
		return err
	}

	// The HTTPS client checks the identity seeded into the old test disk.
	cert := filepath.Join(work.Dir, qemu.Certificate)
	if err := os.MkdirAll(filepath.Dir(cert), 0755); err != nil {
		return err
	}
	if err := fixture.CopyFile(cert, filepath.Join(old, qemu.Certificate)); err != nil {
		return err
	}
	return run(work.Dir, "go", "run", "./src/tests/check-deploy", "-keys", list, "-check", "previous", "previous/output/qemu/node-keys.img")
}
