package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"time"
)

// node is one copy of the claimable image and the QEMU that runs it.
type node struct {
	name       string
	image      string
	deployPort int
	boots      int
	vm         *machine
}

type machine struct {
	cmd     *exec.Cmd
	monitor io.WriteCloser
	console string
	exited  chan struct{}
	err     error
}

// boot starts QEMU on the node's disk, with its deploy port forwarded to
// this machine.
func (c *checker) boot(n *node) error {
	n.boots++
	vm := &machine{console: fmt.Sprintf("%s/check-rotate-%s-boot%d.log", logDir, n.name, n.boots), exited: make(chan struct{})}
	network := fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:44678", n.deployPort)
	vm.cmd = exec.CommandContext(c.ctx, "qemu-system-x86_64",
		"-accel", "tcg", "-m", "512M", "-display", "none", "-no-reboot",
		"-drive", "file="+n.image+",format=raw,if=virtio",
		"-device", "virtio-rng-pci",
		"-nic", network,
		"-serial", "file:"+vm.console,
		"-monitor", "stdio")
	vm.cmd.Stderr = c.log
	// An earlier run's console would look like this boot's until QEMU replaced it.
	err := os.Remove(vm.console)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	vm.monitor, err = vm.cmd.StdinPipe()
	if err != nil {
		return err
	}
	err = vm.cmd.Start()
	if err != nil {
		return fmt.Errorf("start QEMU for %s: %w", n.name, err)
	}
	go func() {
		vm.err = vm.cmd.Wait()
		close(vm.exited)
	}()
	n.vm = vm
	return nil
}

// waitFor calls ready until it succeeds, QEMU stops or bootTimeout passes.
func (c *checker) waitFor(n *node, ready func() error) error {
	deadline := time.Now().Add(bootTimeout)
	for {
		err := ready()
		if err == nil {
			return nil
		}
		select {
		case <-n.vm.exited:
			return fmt.Errorf("QEMU for %s stopped during boot %d: %v", n.name, n.boots, n.vm.err)
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s was not ready within %s on boot %d: %w", n.name, bootTimeout, n.boots, err)
		}
		err = c.pause(200 * time.Millisecond)
		if err != nil {
			return err
		}
	}
}

// waitListening waits for the node's console to report the deploy API.
func (c *checker) waitListening(n *node) error {
	return c.waitFor(n, n.vm.listening)
}

// waitReady waits for a claimed node to answer ghost status.
func (c *checker) waitReady(n *node) error {
	return c.waitFor(n, func() error {
		// A connection made before the guest is listening can stall for
		// seconds, so wait for the console first.
		err := n.vm.listening()
		if err != nil {
			return err
		}
		// Failures are expected while booting, so they stay out of the log.
		_, err = c.runTo(io.Discard, c.app, "status", "--host", n.name, "--json")
		return err
	})
}

// claimCode matches the line on which GoHost prints the code to claim it with.
var claimCode = regexp.MustCompile(`GoHost claim: claim code ([0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]{4}-[0-9A-Z]{4})`)

// code returns the claim code on the node's console, where a person would
// read it.
func (n *node) code() (string, error) {
	console, err := os.ReadFile(n.vm.console)
	if err != nil {
		return "", err
	}
	found := claimCode.FindSubmatch(console)
	if found == nil {
		return "", fmt.Errorf("the console of %s shows no claim code: the image must carry no key list", n.name)
	}
	return string(found[1]), nil
}

// listening returns an error until the console reports the deploy API.
func (vm *machine) listening() error {
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte(deployListening)) {
		return errors.New("the console does not report the deploy API yet")
	}
	return nil
}

// shutdown presses the power button and waits for GoHost to power off.
func (vm *machine) shutdown() error {
	_, err := io.WriteString(vm.monitor, "system_powerdown\n")
	if err != nil {
		return fmt.Errorf("press the power button: %w", err)
	}
	select {
	case <-vm.exited:
	case <-time.After(stopTimeout):
		return fmt.Errorf("GoHost did not power off within %s", stopTimeout)
	}
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	if !bytes.Contains(console, []byte("GoHost init: powering off")) {
		return errors.New("QEMU stopped without GoHost powering off")
	}
	return nil
}

// kill stops QEMU if it is still running. It is safe on a nil machine.
func (vm *machine) kill() {
	if vm == nil {
		return
	}
	_ = vm.cmd.Process.Kill()
	<-vm.exited
}
