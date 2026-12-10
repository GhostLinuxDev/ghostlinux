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

// node is one copy of the image and the QEMU that runs it.
type node struct {
	name string
	// service is what the node is enrolled to run.
	service *service
	image   string
	// names are the extra addresses in the node's certificate: the one an
	// ingress proxy would reach the app node on.
	names                 string
	httpsPort, deployPort int
	boots                 int
	vm                    *machine
}

type machine struct {
	cmd     *exec.Cmd
	monitor io.WriteCloser
	console string
	exited  chan struct{}
	err     error
}

// bootAll starts the two nodes together and waits for each one's deploy
// API. None has settings yet, so nothing else can be asked of them.
func (c *checker) bootAll() error {
	for _, n := range c.nodes() {
		err := c.boot(n)
		if err != nil {
			return err
		}
	}
	for _, n := range c.nodes() {
		err := c.waitListening(n)
		if err != nil {
			return err
		}
	}
	c.step("ok  two nodes booted from the one image")
	return nil
}

// boot starts QEMU on the node's disk, with its HTTPS and deploy ports
// forwarded to this machine.
func (c *checker) boot(n *node) error {
	n.boots++
	vm := &machine{console: fmt.Sprintf("%s/check-nodes-%s-boot%d.log", logDir, n.name, n.boots), exited: make(chan struct{})}
	network := fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci"+
		",hostfwd=tcp:127.0.0.1:%d-:443,hostfwd=tcp:127.0.0.1:%d-:44678",
		n.httpsPort, n.deployPort)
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

// waitListening waits for the node's console to report the deploy API.
func (c *checker) waitListening(n *node) error {
	return c.waitFor(n, n.vm.listening)
}

// waitReady waits for an enrolled node to answer ghost status.
func (c *checker) waitReady(n *node) error {
	return c.waitFor(n, func() error {
		// A connection made before the guest is listening can stall for
		// seconds, so wait for the console first.
		err := n.vm.listening()
		if err != nil {
			return err
		}
		// Failures are expected while booting, so they stay out of the log.
		_, err = c.runTo(io.Discard, n.service.dir, "status", "--host", n.name, "--json")
		return err
	})
}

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

// nodeKey matches the line on which GoHost prints its key's fingerprint.
var nodeKey = regexp.MustCompile(`GoHost identity: node key (SHA256:[A-Za-z0-9+/]+)`)

// enrol makes a new node what its host entry says, by ghost enrol run in its
// service's folder. The fingerprint comes from the console, where a person
// would read it. ghost signs its certificate with the deploy key.
func (c *checker) enrol(n *node) error {
	console, err := os.ReadFile(n.vm.console)
	if err != nil {
		return err
	}
	found := nodeKey.FindSubmatch(console)
	if found == nil {
		return fmt.Errorf("the console of %s does not show the node's key", n.name)
	}
	if !bytes.Contains(console, []byte("this node has no settings")) {
		return fmt.Errorf("the console of %s does not say that the new node has no settings", n.name)
	}
	args := []string{"enrol", "--host", n.name, "--fingerprint", string(found[1]), "--json"}
	if n.names != "" {
		args = append(args, "--names", n.names)
	}
	output, err := c.run(n.service.dir, args...)
	if err != nil {
		return err
	}
	if !bytes.Contains(output, []byte(`"settings":"applied"`)) {
		return fmt.Errorf("%s did not apply its settings: %s", n.name, bytes.TrimSpace(output))
	}
	fmt.Fprintf(c.log, "%s key %s\n", n.name, found[1])
	c.step("ok  %s enrolled from %s/", n.name, n.service.name)
	return nil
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
