package main

import (
	"bytes"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// node is one copy of the image and the QEMU that runs it.
type node struct {
	name string
	// service is what the node is enrolled to run.
	service               *service
	image                 string
	httpsPort, deployPort int
	boots                 int
	vm                    *qemu.Machine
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
		err := n.vm.Wait(c.ctx, bootTimeout, n.vm.Listening)
		if err != nil {
			return err
		}
	}
	c.step("ok  two nodes booted from the one image")
	return nil
}

func (c *checker) boot(n *node) error {
	n.boots++
	vm, err := qemu.Start(c.ctx, c.log, qemu.Config{
		Console:    fmt.Sprintf("%s/check-nodes-%s-boot%d.log", logDir, n.name, n.boots),
		Image:      n.image,
		DeployPort: n.deployPort,
		HTTPSPort:  n.httpsPort,
	})
	if err != nil {
		return err
	}
	n.vm = vm
	return nil
}

// enrol makes a new node what its host entry says, by ghost enrol run in its
// service's folder. The fingerprint comes from the console, where a person
// would read it. ghost signs its certificate with the deploy key.
func (c *checker) enrol(n *node) error {
	fingerprint, err := n.vm.Fingerprint()
	if err != nil {
		return err
	}
	args := []string{"enrol", "--host", n.name, "--fingerprint", fingerprint, "--json"}
	output, err := c.run(n.service.dir, args...)
	if err != nil {
		return err
	}
	if !bytes.Contains(output, []byte(`"settings":"applied"`)) {
		return fmt.Errorf("%s did not apply its settings: %s", n.name, bytes.TrimSpace(output))
	}
	fmt.Fprintf(c.log, "%s key %s\n", n.name, fingerprint)
	c.step("ok  %s enrolled from %s/", n.name, n.service.name)
	return nil
}
