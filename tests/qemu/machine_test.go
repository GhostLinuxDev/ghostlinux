package qemu

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestListening(t *testing.T) {
	vm := &Machine{Console: filepath.Join(t.TempDir(), "console.log")}
	err := vm.Listening()
	if err == nil {
		t.Fatal("expected an error before the console exists")
	}
	for _, test := range []struct {
		console string
		ready   bool
	}{
		{console: "GoHost booted (PID 1)\n"},
		{console: "GoHost deploy: setup failed: no key\n"},
		{console: "2026/11/30 22:06:23 GoHost deploy: serving mTLS on port 44678\n", ready: true},
	} {
		err = os.WriteFile(vm.Console, []byte(test.console), 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = vm.Listening()
		if (err == nil) != test.ready {
			t.Fatalf("console %q: %v", test.console, err)
		}
	}
}

func TestBootOptions(t *testing.T) {
	config := Config{DeployPort: 1234, Image: "disk.img", Console: "boot.log"}
	args := strings.Join(config.args(), " ")
	if !strings.Contains(args, "-no-reboot") || !strings.Contains(args, "restrict=on") ||
		!strings.Contains(args, "hostfwd=tcp:127.0.0.1:1234-:44678") || strings.Contains(args, "-:443") {
		t.Fatalf("rotation boot: %s", args)
	}
	config.HTTPSPort = 5678
	config.AllowReboot = true
	config.ExtraForwards = ",hostfwd=udp:127.0.0.1:1234-:44678"
	config.ExtraArgs = []string{"-nic", "second"}
	args = strings.Join(config.args(), " ")
	if strings.Contains(args, "-no-reboot") ||
		!strings.Contains(args, "hostfwd=tcp:127.0.0.1:5678-:443"+config.ExtraForwards) || !strings.Contains(args, "-nic second") {
		t.Fatalf("deploy boot: %s", args)
	}
}

func TestWait(t *testing.T) {
	vm := &Machine{Console: "boot.log", exited: make(chan struct{})}
	reason := errors.New("no response")
	err := vm.Wait(t.Context(), 0, func() error { return reason })
	if !errors.Is(err, reason) || !strings.Contains(err.Error(), vm.Console) {
		t.Fatalf("timeout: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := vm.Wait(ctx, time.Second, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	vm.err = errors.New("failed to boot")
	close(vm.exited)
	if err := vm.Wait(t.Context(), time.Second, func() error { return nil }); !errors.Is(err, vm.err) {
		t.Fatalf("exit with a ready console: %v", err)
	}
}

func TestEnrolmentRequiresMatchingConsoleState(t *testing.T) {
	vm := &Machine{Console: filepath.Join(t.TempDir(), "boot.log")}
	for _, test := range []struct {
		read                 func() (string, error)
		prefix, value, state string
	}{
		{vm.Fingerprint, "GoHost identity: node key ", "SHA256:x/3+", "this node has no settings"},
		{vm.ClaimCode, "GoHost claim: claim code ", "ABCDE-01234-1234-ABCD", "waits to be claimed"},
	} {
		line := test.prefix + test.value + "\n"
		if err := os.WriteFile(vm.Console, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := test.read(); err == nil {
			t.Fatalf("accepted %q without %q", line, test.state)
		}
		if err := os.WriteFile(vm.Console, []byte(line+test.state), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := test.read()
		if err != nil || got != test.value {
			t.Fatalf("got %q, %v; want %q", got, err, test.value)
		}
	}
}
