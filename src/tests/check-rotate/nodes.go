package main

import (
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/tests/qemu"
)

// node is one copy of the claimable image and the QEMU that runs it.
type node struct {
	name       string
	image      string
	deployPort int
	boots      int
	vm         *qemu.Machine
}

func (c *checker) boot(n *node) error {
	n.boots++
	vm, err := qemu.Start(c.ctx, c.log, qemu.Config{
		Console:    fmt.Sprintf("%s/check-rotate-%s-boot%d.log", logDir, n.name, n.boots),
		Image:      n.image,
		DeployPort: n.deployPort,
	})
	if err != nil {
		return err
	}
	n.vm = vm
	return nil
}
