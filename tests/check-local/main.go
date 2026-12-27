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

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

func main() {
	previous := flag.Bool("previous", false, "upgrade from a previous release in QEMU")
	manager := flag.Bool("manager", false, "test crash rollback across a manager restart")
	flag.Parse()
	if *previous && *manager {
		fmt.Fprintln(os.Stderr, "choose either -previous or -manager")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *previous, *manager); err != nil {
		name := "check-local"
		if *manager {
			name = "check-manager"
		} else if *previous {
			name = "check-previous"
		}
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, previous, manager bool) (err error) {
	logPath := "output/log/check-local.log"
	if manager {
		logPath = "output/log/check-manager.log"
	}
	var tag string
	if previous {
		logPath = "output/log/check-previous.log"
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
	if err := copyInputs(ctx, work.Dir); err != nil {
		return fmt.Errorf("copy build inputs: %w", err)
	}

	// Keep credentials out of the directories mounted into Docker.
	config := filepath.Join(work.Dir, "config")
	env := localEnv(os.Environ(), config)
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

	list := filepath.Join(config, "ghost", "keys", "operator.json")
	if previous {
		err = checkPrevious(ctx, work, env, list, tag)
	} else if manager {
		err = checkManager(ctx, work, env, list)
	} else {
		err = checkLocal(ctx, work, env, list)
	}
	if err != nil {
		// Make's diagnostic paths are inside the disposable build.
		for _, name := range []string{"output/log/gohost-image.log", "previous/output/log/gohost-image.log", "output/log/check-deploy.log", "output/log/check-deploy-boot1.log"} {
			data, readErr := os.ReadFile(filepath.Join(work.Dir, name))
			if readErr == nil {
				fmt.Fprintf(work.Log, "\n== %s\n%s", name, data)
			}
		}
		return fmt.Errorf("%w (see %s)", err, logPath)
	}
	return nil
}

func checkManager(ctx context.Context, work *fixture.Workspace, env []string, list string) error {
	dest := filepath.Join(work.Dir, "gohost/init/src/app/crash_manager_linux.go")
	if err := fixture.CopyFile(dest, "tests/check-local/testdata/crash_manager.go"); err != nil {
		return err
	}
	run := func(tool string, args ...string) error {
		cmd := exec.CommandContext(ctx, tool, args...)
		cmd.Dir, cmd.Env = work.Dir, env
		cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, work.Log), io.MultiWriter(os.Stderr, work.Log)
		return cmd.Run()
	}
	if err := run("make", "--no-print-directory", "-j1", "NODE_RELEASE=", "NODE_LIST="+list, "image", "qemu-images"); err != nil {
		return err
	}
	return run("go", "run", "./tests/check-deploy", "-keys", list, "-check", "manager", "output/qemu/node-keys.img")
}

func checkLocal(ctx context.Context, work *fixture.Workspace, env []string, list string) error {
	ports, err := qemu.FreePorts(1)
	if err != nil {
		return err
	}
	fmt.Println("Building disposable images and running boot and deploy checks.")
	cmd := exec.CommandContext(ctx, "make", "--no-print-directory", "-j1",
		"NODE_RELEASE=", "NODE_LIST="+list, fmt.Sprintf("CHECK_HTTP_PORT=%d", ports[0]),
		"image", "check", "check-deploy")
	cmd.Dir, cmd.Env = work.Dir, env
	cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, work.Log), io.MultiWriter(os.Stderr, work.Log)
	return cmd.Run()
}

// Keep outer NODE_LIST and output overrides out of recursive make.
func localEnv(parent []string, config string) []string {
	var env []string
	for _, entry := range parent {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "GHOST_") {
			continue
		}
		switch name {
		case "XDG_CONFIG_HOME", "GOWORK", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKEFILES":
			continue
		}
		env = append(env, entry)
	}
	return append(env, "XDG_CONFIG_HOME="+config, "GOWORK=off")
}

// Include uncommitted build inputs while excluding operator lists, app config and
// binaries.
func copyInputs(ctx context.Context, dir string) error {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
		"Makefile", "go.mod", "go.sum", "apps/canary/Makefile", "tests/qemu/images.sh",
		"src/build", "src/*.go", "tests/*.go", "ghost/*.go", "gohost/*.go", "apps/canary/*.go", "apps/ghostgit/*.go")
	cmd.Stderr = os.Stderr
	paths, err := cmd.Output()
	if err != nil {
		return err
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
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected a regular file at %s", name)
		}
		target := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := fixture.CopyFile(target, name); err != nil {
			return err
		}
	}

	return copyKernel(".", dir)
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
