// Only the boot disk comes from the tag. Reuse the check-local snapshot.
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
	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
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

// Select paths from the tag because older releases kept QEMU scripts under src and
// git archive rejects absent paths.
func previousInputs(ctx context.Context, ref string) ([]string, error) {
	inputs := []string{"Makefile", "go.mod", "go.sum", "apps/canary", "src", "ghost", "gohost"}
	cmd := exec.CommandContext(ctx, "git", "ls-tree", "--name-only", ref, "--", "tests")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list build inputs for %s: %w", ref, err)
	}
	if len(out) != 0 {
		inputs = append(inputs, "tests")
	}
	return inputs, nil
}

func (r *runner) previous(ctx context.Context, tag string, currentReady bool) error {
	fmt.Fprintf(io.MultiWriter(os.Stdout, r.Log), "Checking the upgrade from %s to the working tree.\n", tag)
	if !currentReady {
		if err := r.run(ctx, r.Dir, "make", "--silent", "build", "NODE_RELEASE=", "NODE_LIST="); err != nil {
			return err
		}
	}
	old := filepath.Join(r.Dir, "previous")
	if err := os.MkdirAll(filepath.Join(old, "gohost/bin"), 0755); err != nil {
		return err
	}
	ref := "refs/tags/" + tag
	commit, err := exec.CommandContext(ctx, "git", "rev-parse", "--verify", ref+"^{commit}").Output()
	if err != nil {
		return err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(commit))
	cache = filepath.Join(cache, "ghostlinux", "check-previous", tag+"-"+id)
	disk := filepath.Join(cache, "node.img")
	if _, err := os.Stat(disk); errors.Is(err, os.ErrNotExist) {
		if err := r.buildPrevious(ctx, old, tag, id, cache); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		fmt.Fprintln(io.MultiWriter(os.Stdout, r.Log), "Reusing cached keyless image for", tag)
		if err := fixture.CopyFile(filepath.Join(old, "gohost/bin/gohost"), filepath.Join(cache, "gohost")); err != nil {
			return err
		}
	}
	if err := r.seedImage(ctx, disk, nil); err != nil {
		return err
	}
	return r.run(ctx, r.Dir, "go", "run", "./tests/check-deploy", "-check", "previous", "output/qemu/node-keys.img")
}

// Cache only the immutable keyless disk and the binary used to verify its
// identity. Kernel build files stay in the disposable workspace.
func (r *runner) buildPrevious(ctx context.Context, old, tag, ref, cache string) error {
	archive := filepath.Join(r.Dir, "previous.tar")
	inputs, err := previousInputs(ctx, ref)
	if err != nil {
		return err
	}
	args := []string{"archive", "--output=" + archive, ref, "--"}
	if err := r.run(ctx, ".", "git", append(args, inputs...)...); err != nil {
		return err
	}
	if err := r.run(ctx, old, "tar", "-xf", archive); err != nil {
		return err
	}

	if err := copyKernel(r.Dir, old); err != nil {
		return err
	}
	if err := r.run(ctx, old, "make", "--silent", "image", "NODE_RELEASE="+tag, "NODE_LIST="); err != nil {
		return err
	}
	image, err := builtImage(old)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cache), 0700); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Dir(cache), ".build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := fixture.CopyFile(filepath.Join(staging, "node.img"), image); err != nil {
		return err
	}
	if err := fixture.CopyFile(filepath.Join(staging, "gohost"), filepath.Join(old, "gohost/bin/gohost")); err != nil {
		return err
	}
	return os.Rename(staging, cache)
}
