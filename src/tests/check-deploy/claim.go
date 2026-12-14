package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// claimCode matches the line on which a node that holds no roots prints the
// code to claim it with.
var claimCode = regexp.MustCompile(`GoHost claim: claim code ([0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]{4}-[0-9A-Z]{4})`)

// checkClaim boots a copy of the image that carries no key list, as one
// public image would, and claims the node with the code on its console: ghost
// refuses to enrol it without the code, and sends nothing for a code whose
// check is of another key. Claimed, the node trusts the key list it was sent
// and serves ghost as any enrolled node.
func (c *checker) checkClaim(unclaimed string) error {
	claiming := *c
	claiming.image = filepath.Join(filepath.Dir(c.image), "unclaimed.img")
	claiming.enrolled = false
	claiming.claim = true
	// The claimed node has no volume: the first node's is still in use.
	claiming.volumeSource, claiming.volume = "", ""
	// The new node follows no feed, so that nothing restarts it here.
	claiming.updates = false
	err := claiming.configure("", healthPath)
	if err != nil {
		return err
	}
	err = copyFile(claiming.image, unclaimed)
	if err != nil {
		return fmt.Errorf("copy the unclaimed image (run make image first): %w", err)
	}
	defer os.Remove(claiming.image)
	err = os.Truncate(claiming.image, diskSize)
	if err != nil {
		return err
	}
	vm, err := claiming.boot(5, false)
	if err != nil {
		return err
	}
	defer func() { vm.kill() }()
	err = claiming.expectUnavailable("no release has been deployed")
	if err != nil {
		return fmt.Errorf("claimed node: %w", err)
	}
	c.step("ok  a node with no key list was claimed with the code on its console, after ghost refused it without the code and sent nothing for a wrong check")
	return vm.shutdown()
}

// claimNode enrols a node that holds no roots: ghost needs the code on its
// console, and checks the key it reaches against the code before it sends
// anything.
func (c *checker) claimNode(vm *machine) error {
	console, err := os.ReadFile(vm.console)
	if err != nil {
		return err
	}
	found := claimCode.FindSubmatch(console)
	if found == nil {
		return errors.New("the console does not show a claim code")
	}
	if !bytes.Contains(console, []byte("waits to be claimed")) {
		return errors.New("the console does not say that the node waits to be claimed")
	}
	code := string(found[1])

	_, err = c.run("enrol", "--host", hostName, "--json")
	if err == nil || !strings.Contains(err.Error(), "--code") {
		return fmt.Errorf("enrolled a node that holds no roots without its code: %v", err)
	}

	// A code whose check is of another key, as when something poses as the
	// node, is not used. The node's code still works after it.
	other := "0"
	if strings.HasSuffix(code, "0") {
		other = "1"
	}
	_, err = c.run("enrol", "--host", hostName, "--json", "--code", code[:len(code)-1]+other)
	if err == nil || !strings.Contains(err.Error(), "Nothing was sent") {
		return fmt.Errorf("enrolled with a code whose check is of another key: %v", err)
	}

	output, err := c.run("enrol", "--host", hostName, "--json", "--code", code)
	if err != nil {
		return err
	}
	if !bytes.Contains(output, []byte(`"settings":"applied"`)) || !bytes.Contains(output, []byte(`"key_list"`)) {
		return fmt.Errorf("the claimed node did not take its settings and key list: %s", bytes.TrimSpace(output))
	}
	c.enrolled = true
	return nil
}
