package fixture

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// Ghost is built from the checkout into the check's temporary directory.
// Env, if supplied, applies only to that CLI's child process.
type Ghost struct {
	Path string
	Env  []string
}

func (g Ghost) Build(ctx context.Context, log io.Writer) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-o", g.Path, "./ghost")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build ghost: %w", err)
	}
	return nil
}

// Run logs the command and output but returns only stdout for JSON decoding.
func (g Ghost) Run(ctx context.Context, log io.Writer, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, g.Path, args...)
	cmd.Dir = dir
	cmd.Env = g.Env
	cmd.Stdout = io.MultiWriter(&stdout, log)
	cmd.Stderr = io.MultiWriter(&stderr, log)
	command := commandLine(args)
	fmt.Fprintf(log, "$ cd %s && ghost %s\n", filepath.Base(dir), command)
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("ghost %s in %s: %w: %s", command, filepath.Base(dir), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// Claim codes belong on the temporary node's console, not in CLI logs.
func commandLine(args []string) string {
	args = append([]string(nil), args...)
	for i, arg := range args {
		if arg == "--code" && i+1 < len(args) {
			args[i+1] = "[redacted]"
		}
		if strings.HasPrefix(arg, "--code=") {
			args[i] = "--code=[redacted]"
		}
	}
	return strings.Join(args, " ")
}

// WaitStatus waits for a previously enrolled node to answer after a restart.
// Keep transient connection errors out of the log while the guest boots.
func (g Ghost) WaitStatus(ctx context.Context, vm *qemu.Machine, timeout time.Duration, dir, host string) error {
	return vm.Wait(ctx, timeout, func() error {
		if err := vm.Listening(); err != nil {
			return err
		}
		_, err := g.Run(ctx, io.Discard, dir, "status", "--host", host, "--json")
		return err
	})
}
