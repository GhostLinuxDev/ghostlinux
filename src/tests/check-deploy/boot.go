package main

import (
	"bytes"
	"fmt"
	"io"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// boot waits for the deploy API and, when serving is true, the app.
func (c *checker) boot(number int, serving bool) (*qemu.Machine, error) {
	config := qemu.Config{
		Console:       fmt.Sprintf("%s/check-deploy-boot%d.log", logDir, number),
		Image:         c.image,
		DeployPort:    c.deployPort,
		HTTPSPort:     c.httpsPort,
		AllowReboot:   true, // ghost upgrade restarts the node.
		ExtraForwards: fmt.Sprintf(",hostfwd=udp:127.0.0.1:%d-:44678%s", c.deployPort, c.feedForward()),
		// GoHost configures eth1 from the node's settings.
		ExtraArgs: []string{
			"-nic", fmt.Sprintf("user,restrict=on,ipv6=off,model=virtio-net-pci,net=%s,hostfwd=tcp:127.0.0.1:%d-%s:443", privateNetwork, c.privatePort, privateAddress),
		},
	}
	if c.volumeSource != "" {
		// DigitalOcean exposes the volume name as a SCSI device ID
		// alongside the virtio boot disk.
		config.ExtraArgs = append(config.ExtraArgs,
			"-device", "virtio-scsi-pci",
			"-drive", "file="+c.volumeImage+",format=raw,if=none,id=volume",
			"-device", "scsi-hd,drive=volume,vendor=DO,product=Volume,device_id="+volumeName)
	}
	vm, err := qemu.Start(c.ctx, c.log, config)
	if err != nil {
		return nil, err
	}
	if err := c.waitReady(vm, serving); err != nil {
		vm.Kill()
		return nil, fmt.Errorf("boot %d: %w", number, err)
	}
	fmt.Fprintf(c.log, "ok  boot %d is ready\n", number)
	return vm, nil
}

func (c *checker) waitReady(vm *qemu.Machine, serving bool) error {
	deadline := time.Now().Add(bootTimeout)
	if err := vm.Wait(c.ctx, bootTimeout, vm.Listening); err != nil {
		return err
	}
	// Enrol only once. Retrying could prompt for a passphrase each time.
	if !c.enrolled {
		if err := c.enrol(vm); err != nil {
			return fmt.Errorf("enrol the node: %w", err)
		}
	}
	ready := *c
	ready.log = io.Discard
	return vm.Wait(c.ctx, time.Until(deadline), func() error {
		_, err := ready.status()
		if err == nil && serving {
			_, err = ready.appVersion()
		}
		return err
	})
}

// enrol gives the node a certificate for its own key, as a new node needs
// before ghost will talk to it. The fingerprint comes from the console, where
// a person would read it. ghost signs its certificate with the deploy key.
func (c *checker) enrol(vm *qemu.Machine) error {
	if c.claim {
		return c.claimNode(vm)
	}
	fingerprint, err := vm.Fingerprint()
	if err != nil {
		return err
	}
	output, err := c.run("enrol", "--host", hostName, "--fingerprint", fingerprint, "--json")
	if err != nil {
		return err
	}
	if !bytes.Contains(output, []byte(`"settings":"applied"`)) {
		return fmt.Errorf("the new node did not apply its settings: %s", bytes.TrimSpace(output))
	}
	c.enrolled = true
	fmt.Fprintf(c.log, "node key %s\n", fingerprint)
	c.step("ok  node enrolled and told to run %s", appName)
	return nil
}
