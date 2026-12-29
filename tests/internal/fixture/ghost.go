package fixture

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

// IsolatedEnv keeps operator settings and recursive Make overrides out of tests.
func IsolatedEnv(parent []string, config string) []string {
	var env []string
	for _, entry := range parent {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "GHOST_") {
			continue
		}
		switch name {
		case "NODE_LIST", "XDG_CONFIG_HOME", "GOWORK", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKEFILES":
			continue
		}
		env = append(env, entry)
	}
	return append(env, "XDG_CONFIG_HOME="+config, "GOWORK=off", "GHOST_NO_KEYCHAIN=1")
}

// Ghost runs a temporary CLI build. Env applies only to the child process.
type Ghost struct {
	Path string
	Env  []string
}

func (g Ghost) Build(ctx context.Context, log io.Writer) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-o", g.Path, "./ghost")
	cmd.Env = g.Env
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build ghost: %w", err)
	}
	return nil
}

// Run logs the command and output but returns only stdout for JSON decoding.
func (g Ghost) Run(ctx context.Context, log io.Writer, dir string, args ...string) ([]byte, error) {
	if g.Env == nil {
		return nil, fmt.Errorf("missing isolated ghost environment")
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, g.Path, args...)
	// A test CLI must never open the operator’s controlling terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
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

// WaitStatus suppresses transient connection errors during reboot.
func (g Ghost) WaitStatus(ctx context.Context, vm *qemu.Machine, timeout time.Duration, dir, host string) error {
	return vm.Wait(ctx, timeout, func() error {
		if err := vm.Listening(); err != nil {
			return err
		}
		_, err := g.Run(ctx, io.Discard, dir, "status", "--host", host, "--json")
		return err
	})
}
