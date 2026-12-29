package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
)

func fileHash(path string) ([32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// Upgrade the published disk after adding the disposable public list.
func (c *checker) checkPrevious() error {
	vm, err := c.boot(1, false)
	if err != nil {
		return err
	}
	defer vm.Kill()
	// Seed both slots so the upgrade must preserve the rollback target.
	previous, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	id, err := c.deploy("", healthPath)
	if err != nil {
		return err
	}
	if err := c.expect(id, previous, "active"); err != nil {
		return err
	}
	before, err := c.status()
	if err != nil {
		return err
	}
	// The release disk was verified before seeding. Check that the guest
	// actually booted that exact initramfs with our test list appended.
	expected, err := os.ReadFile("output/qemu/initramfs.sha256")
	if err != nil {
		return err
	}
	if before.Initramfs == "" || before.Initramfs != strings.TrimSpace(string(expected)) {
		return fmt.Errorf("booted initramfs %s, want the seeded release %s", before.Initramfs, expected)
	}
	if before.Trust.NodeKey == "" || before.Trust.CertificateSigner == "" || before.KeyLists["operator"] == 0 {
		return errors.New("old node did not report its identity, certificate signer and operator list")
	}
	c.step("ok  tagged node is serving the app with a rollback release")

	host, err := fileHash("gohost/bin/gohost")
	if err != nil {
		return err
	}
	// Ghost runs in the canary app directory, not in the build root.
	kernelPath, err := filepath.Abs(nodeKernel)
	if err != nil {
		return err
	}
	bootPath, err := filepath.Abs(nodeInitramfs)
	if err != nil {
		return err
	}
	kernel, err := fileHash(kernelPath)
	if err != nil {
		return err
	}
	boot, err := fileHash(bootPath)
	if err != nil {
		return err
	}
	if err := c.upgradePair(id, previous, kernelPath, bootPath, host, kernel, before); err != nil {
		return err
	}
	after, err := c.status()
	if err != nil {
		return err
	}
	if after.Initramfs != hex.EncodeToString(boot[:]) {
		return fmt.Errorf("booted initramfs %s, want %x", after.Initramfs, boot)
	}
	if before.Trust != after.Trust || !maps.Equal(before.KeyLists, after.KeyLists) {
		return errors.New("node identity, certificate signer or key list versions changed during upgrade")
	}
	if err := c.expectOnPrivate(id); err != nil {
		return err
	}
	home, err := c.appHomeOn(c.httpsPort)
	if err != nil {
		return err
	}
	if home.Config != checkConfig {
		return errors.New("the upgraded app lost its deployed configuration")
	}
	c.step("ok  upgraded to the working tree and kept both releases, config, private address and node credentials")
	return vm.Shutdown(stopTimeout)
}
