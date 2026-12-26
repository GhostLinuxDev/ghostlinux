package qemu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"time"
)

// Config describes one boot of a disposable disk. Only the deploy checks
// need guest reboots, extra port forwards, a second NIC or an attached volume.
type Config struct {
	Image, Console        string
	DeployPort, HTTPSPort int // HTTPSPort is zero for the rotation checks.
	AllowReboot           bool
	ExtraForwards         string
	ExtraArgs             []string
}

func (c Config) args() []string {
	network := fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:44678", c.DeployPort)
	if c.HTTPSPort != 0 {
		network += fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-:443", c.HTTPSPort)
	}
	args := []string{"-accel", "tcg", "-m", "512M", "-display", "none"}
	if !c.AllowReboot {
		args = append(args, "-no-reboot")
	}
	// Boot the system disk first even when a data volume is attached.
	args = append(args,
		"-drive", "file="+c.Image+",format=raw,if=none,id=boot",
		"-device", "virtio-blk-pci,drive=boot,bootindex=0",
		"-device", "virtio-rng-pci",
		"-nic", network+c.ExtraForwards,
		"-serial", "file:"+c.Console,
		"-monitor", "stdio")
	return append(args, c.ExtraArgs...)
}

// Machine owns a running QEMU process. Call Kill on cleanup even when
// expecting the guest to shut down cleanly.
type Machine struct {
	Console string
	cmd     *exec.Cmd
	monitor io.WriteCloser
	exited  chan struct{}
	err     error // written before exited closes
}

// Start launches QEMU without waiting for the guest, so two nodes can boot together.
func Start(ctx context.Context, log io.Writer, config Config) (*Machine, error) {
	// A previous boot's log must never satisfy the readiness check.
	if err := os.Remove(config.Console); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", config.args()...)
	cmd.Stderr = log
	monitor, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		monitor.Close()
		return nil, fmt.Errorf("start QEMU (%s): %w", config.Console, err)
	}
	vm := &Machine{Console: config.Console, cmd: cmd, monitor: monitor, exited: make(chan struct{})}
	go func() {
		vm.err = cmd.Wait()
		close(vm.exited)
	}()
	return vm, nil
}

// Wait retries a readiness check until success, cancellation or guest exit.
// Report the last failure and the console for this particular boot.
func (vm *Machine) Wait(ctx context.Context, timeout time.Duration, check func() error) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// A stale console can still report success after QEMU has exited.
		select {
		case <-vm.exited:
			return vm.exitError()
		default:
		}
		err := check()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-vm.exited:
			return vm.exitError()
		case <-timer.C:
			return fmt.Errorf("not ready within %s (%s): %w", timeout, vm.Console, err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Read err only after exited closes.
func (vm *Machine) exitError() error {
	if vm.err != nil {
		return fmt.Errorf("QEMU stopped (%s): %w", vm.Console, vm.err)
	}
	return fmt.Errorf("QEMU stopped before ready (%s)", vm.Console)
}

// Listening checks the console before making a connection, which can stall
// for seconds while the guest is still booting.
func (vm *Machine) Listening() error {
	console, err := os.ReadFile(vm.Console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte("GoHost deploy: serving mTLS")) {
		return errors.New("the console does not report the deploy API yet")
	}
	return nil
}

// Shutdown presses the power button and checks that GoHost powered off.
func (vm *Machine) Shutdown(timeout time.Duration) error {
	if _, err := io.WriteString(vm.monitor, "system_powerdown\n"); err != nil {
		return fmt.Errorf("press the power button: %w", err)
	}
	select {
	case <-vm.exited:
		if vm.err != nil {
			return fmt.Errorf("QEMU stopped (%s): %w", vm.Console, vm.err)
		}
	case <-time.After(timeout):
		return fmt.Errorf("GoHost did not power off within %s (%s)", timeout, vm.Console)
	}
	console, err := os.ReadFile(vm.Console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte("GoHost init: powering off")) {
		return fmt.Errorf("QEMU stopped without GoHost powering off (%s)", vm.Console)
	}
	return nil
}

// Kill stops QEMU and waits for its disk to be released. Safe on a nil machine.
func (vm *Machine) Kill() {
	if vm == nil {
		return
	}
	_ = vm.cmd.Process.Kill()
	<-vm.exited
}

// FreePorts finds distinct loopback ports for QEMU's host forwards.
func FreePorts(count int) ([]int, error) {
	var ports []int
	for range count {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("find a free port: %w", err)
		}
		defer listener.Close()
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}

var nodeKey = regexp.MustCompile(`GoHost identity: node key (SHA256:[A-Za-z0-9+/]+)`)
var claimCode = regexp.MustCompile(`GoHost claim: claim code ([0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]{4}-[0-9A-Z]{4})`)

// Fingerprint reads the key of a new node before enrolment.
func (vm *Machine) Fingerprint() (string, error) {
	console, err := os.ReadFile(vm.Console)
	if err != nil {
		return "", err
	}
	found := nodeKey.FindSubmatch(console)
	if found == nil {
		return "", fmt.Errorf("no node key on %s", vm.Console)
	}
	if !bytes.Contains(console, []byte("this node has no settings")) {
		return "", fmt.Errorf("%s does not say that the new node has no settings", vm.Console)
	}
	return string(found[1]), nil
}

// ClaimCode reads the code printed by a node booted without a key list.
func (vm *Machine) ClaimCode() (string, error) {
	console, err := os.ReadFile(vm.Console)
	if err != nil {
		return "", err
	}
	found := claimCode.FindSubmatch(console)
	if found == nil {
		return "", fmt.Errorf("no claim code on %s: the image must carry no key list", vm.Console)
	}
	if !bytes.Contains(console, []byte("waits to be claimed")) {
		return "", fmt.Errorf("%s does not say that the node waits to be claimed", vm.Console)
	}
	return string(found[1]), nil
}
