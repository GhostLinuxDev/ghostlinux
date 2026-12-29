// Command check-local tests the working tree with a disposable operator and
// images. Run from the repository root.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

func main() {
	target := flag.String("target", "check-local", "Make check target")
	previous := flag.Bool("previous", false, "upgrade from a previous release in QEMU")
	manager := flag.Bool("manager", false, "test crash rollback across a manager restart")
	flag.Parse()
	if *previous && *manager {
		fmt.Fprintln(os.Stderr, "choose either -previous or -manager")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *manager {
		*target = "check-manager"
	}
	if *previous {
		*target = "check-previous"
	}
	if err := run(ctx, *target); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", *target, err)
		os.Exit(1)
	}
}

var suites = map[string][]string{
	"check-local":           {"boot", ""},
	"check-deploy":          {""},
	"check-upgrade":         {"upgrade"},
	"check-recovery":        {"recovery"},
	"check-claim":           {"claim"},
	"check-manager":         {"manager"},
	"check-git":             {"git"},
	"check-nodes":           {"nodes"},
	"check-rotate":          {"rotate"},
	"check-deploy-extended": {"all", "nodes", "rotate"},
	"check-all":             {"boot", "dhcp", "all", "nodes", "rotate", "git"},
}

func run(ctx context.Context, target string) (err error) {
	previous := target == "check-previous"
	if _, ok := suites[target]; !ok && !previous {
		return fmt.Errorf("unknown check %q", target)
	}
	logPath := "output/log/" + target + ".log"
	var tag string
	if previous {
		tag, err = previousTag(ctx)
		if err != nil {
			return err
		}
	}
	for _, tool := range []string{"git", "docker", "qemu-system-x86_64"} {
		if _, err := exec.LookPath(tool); err != nil {
			return err
		}
	}
	work, err := fixture.NewWorkspace(logPath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, work.Close()) }()
	newest, err := copyInputs(ctx, work.Dir)
	if err != nil {
		return fmt.Errorf("copy build inputs: %w", err)
	}

	// Never use live operator keys in tests. Generate a fresh operator outside
	// the Docker mounts and use it in place for both the image and the CLI.
	config := filepath.Join(work.Dir, "config")
	env := fixture.IsolatedEnv(os.Environ(), config)
	cli := fixture.Ghost{Path: filepath.Join(work.Dir, "bin", "ghost"), Env: env}
	if err := cli.Build(ctx, work.Log); err != nil {
		return fmt.Errorf("%w (see %s)", err, logPath)
	}
	app := filepath.Join(work.Dir, "operator")
	if err := os.Mkdir(app, 0700); err != nil {
		return err
	}
	if _, err := cli.Run(ctx, io.Discard, app, "init", "--keys"); err != nil {
		return err
	}
	cli.Env = append(env, "GHOST_NEW_ROOT_PASSPHRASE=disposable check-local root")
	if _, err := cli.Run(ctx, io.Discard, app, "root", "new", "local"); err != nil {
		return err
	}

	suite := &runner{Workspace: work, env: env, list: filepath.Join(config, "ghost", "keys", "operator.json")}
	image, err := reuseImage(work.Dir, newest)
	if err != nil {
		return err
	}
	if image != "" {
		fmt.Fprintln(io.MultiWriter(os.Stdout, work.Log), "Reusing keyless image", image)
	}
	if previous {
		err = suite.previous(ctx, tag, image != "")
	} else {
		err = suite.check(ctx, target, image)
	}
	if err != nil {
		// Make's diagnostic paths are inside the disposable build.
		for _, name := range []string{
			"output/log/gohost-image.log", "previous/output/log/gohost-image.log",
			"output/log/check-deploy.log", "output/log/check-deploy-boot1.log",
			"output/log/check-nodes.log", "output/log/check-rotate.log",
		} {
			data, readErr := os.ReadFile(filepath.Join(work.Dir, name))
			if readErr == nil {
				fmt.Fprintf(work.Log, "\n== %s\n%s", name, data)
			}
		}
		return fmt.Errorf("%w (see %s)", err, logPath)
	}
	return nil
}

// All commands share the same disposable operator, workspace and log.
type runner struct {
	*fixture.Workspace
	env  []string
	list string
}

func (r *runner) run(ctx context.Context, dir, tool string, args ...string) error {
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Dir, cmd.Env = dir, r.env
	cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, r.Log), io.MultiWriter(os.Stderr, r.Log)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s in %s: %w", tool, dir, err)
	}
	return nil
}

func (r *runner) check(ctx context.Context, target, image string) error {
	run := func(tool string, args ...string) error { return r.run(ctx, r.Dir, tool, args...) }
	if target == "check-manager" {
		dest := filepath.Join(r.Dir, "gohost/init/src/app/crash_manager_linux.go")
		if err := fixture.CopyFile(dest, "tests/check-local/testdata/crash_manager.go"); err != nil {
			return err
		}
	}
	var overlay []byte
	if image != "" && target == "check-manager" {
		// Only PID 1 changes for this test. Override it in the disposable initramfs.
		if err := run("env", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0",
			"go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", "bin/test-init", "./gohost/init"); err != nil {
			return err
		}
		binary, err := os.ReadFile(filepath.Join(r.Dir, "bin/test-init"))
		if err != nil {
			return err
		}
		overlay, err = fixture.FileArchive("gohost", 0100755, binary)
		if err != nil {
			return err
		}
	}
	if image == "" {
		if err := run("make", "--no-print-directory", "NODE_RELEASE=", "NODE_LIST=", "image"); err != nil {
			return err
		}
		var err error
		image, err = builtImage(r.Dir)
		if err != nil {
			return err
		}
	}
	if err := r.seedImage(ctx, image, overlay); err != nil {
		return err
	}
	for _, group := range suites[target] {
		var err error
		switch group {
		case "boot", "dhcp":
			ports, portErr := qemu.FreePorts(1)
			if portErr != nil {
				return portErr
			}
			goal := "check"
			if group == "dhcp" {
				goal = "check-dhcp"
			}
			err = run("make", goal, fmt.Sprintf("CHECK_HTTP_PORT=%d", ports[0]))
		case "manager":
			err = run("go", "run", "./tests/check-deploy", "-check", "manager", "output/qemu/node-keys.img")
		case "nodes":
			err = run("go", "run", "./tests/check-nodes", "output/qemu/node-keys.img")
		case "rotate":
			err = run("go", "run", "./tests/check-rotate", "output/qemu/node.img")
		default:
			if group == "git" {
				if err := run("make", "-C", "apps/ghostgit/git", "ghost-build"); err != nil {
					return err
				}
			}
			err = run("go", "run", "./tests/check-deploy", "-check", group,
				"-unclaimed", "output/qemu/node.img", "-volume", "output/check-volume.img",
				"output/qemu/node-keys.img")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Include uncommitted build inputs while excluding operator lists, app config and
// binaries.
func copyInputs(ctx context.Context, dir string) (time.Time, error) {
	var newest time.Time
	cmd := exec.CommandContext(ctx, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
		"Makefile", "go.mod", "go.sum", "apps/canary/Makefile", "apps/ghostgit/git/Makefile", "apps/ghostgit/git/build.sh", "tests/qemu/images.sh",
		"src/build", "src/*.go", "tests/*.go", "ghost/*.go", "gohost/*.go", "apps/canary/*.go", "apps/ghostgit/*.go")
	cmd.Stderr = os.Stderr
	paths, err := cmd.Output()
	if err != nil {
		return newest, err
	}
	for path := range bytes.SplitSeq(paths, []byte{0}) {
		if len(path) == 0 {
			continue
		}
		name := string(path)
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue // Deleted from the working tree.
		}
		if err != nil {
			return newest, err
		}
		if !info.Mode().IsRegular() {
			return newest, fmt.Errorf("expected a regular file at %s", name)
		}
		if !strings.HasPrefix(name, "tests/") && !strings.HasPrefix(name, "ghost/") &&
			!strings.HasPrefix(name, "apps/ghostgit/") && !strings.HasSuffix(name, "_test.go") &&
			info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		target := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return newest, err
		}
		if err := fixture.CopyFile(target, name); err != nil {
			return newest, err
		}
	}

	return newest, copyKernel(".", dir)
}

func copyKernel(from, dir string) error {
	// The existing kernel build verifies the cache key before reusing these.
	output := filepath.Join(dir, "output")
	if err := os.Mkdir(output, 0755); err != nil {
		return err
	}
	for _, name := range []string{"bzImage", "kernel.hash", "gen_init_cpio"} {
		err := fixture.CopyFile(filepath.Join(output, name), filepath.Join(from, "output", name))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return os.Chmod(filepath.Join(output, "gen_init_cpio"), 0700)
}
