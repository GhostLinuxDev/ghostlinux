package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// nodeInitramfs is the boot file in the image under test, which make
	// image builds beside it.
	nodeInitramfs = "output/initramfs-node.cpio.gz"
	// nodeKernel is the kernel in the image under test.
	nodeKernel = "output/bzImage"
	// upgradeTimeout is how long the node has to take a boot file, stop,
	// restart and answer again.
	upgradeTimeout = "30s"
	// upgradedInitramfs is the boot file with another GoHost that
	// upgradeGoHost makes, in the folder of the ghost under test.
	upgradedInitramfs = "initramfs-upgrade.cpio.gz"
	// upgradedKernel is the padded kernel that upgradeKernel makes there.
	upgradedKernel = "bzImage-upgrade"
)

// upgradeLocal sends kernel and initramfs to the node together, as a local
// build, with ghost upgrade --local and the further arguments given.
func (c *checker) upgradeLocal(kernel, initramfs string, args ...string) ([]byte, error) {
	kernel, err := filepath.Abs(kernel)
	if err != nil {
		return nil, err
	}
	initramfs, err = filepath.Abs(initramfs)
	if err != nil {
		return nil, err
	}
	return c.run(append([]string{"upgrade", "--local", "--kernel", kernel, "--initramfs", initramfs,
		"--host", hostName, "--timeout", upgradeTimeout}, args...)...)
}

// upgradeGoHost replaces GoHost on the running node with another build of
// it, sent with the image's kernel, and checks that the node restarted into
// that build with its release still running. The node's status names the
// executable it runs, so this shows that GRUB loaded the new boot file and
// not the one it replaced.
func (c *checker) upgradeGoHost(current, previous string) error {
	temp := filepath.Dir(c.ghost)
	executable := filepath.Join(temp, "gohost")
	// A build ID of its own makes this executable differ from the image's.
	build := exec.CommandContext(c.ctx, "go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid=check-deploy-"+c.nonce, "-o", executable, "./gohost")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	build.Stdout, build.Stderr = c.log, c.log
	err := build.Run()
	if err != nil {
		return fmt.Errorf("build another GoHost: %w", err)
	}
	gohost, err := os.ReadFile(executable)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(gohost)
	want := hex.EncodeToString(sum[:])
	original, err := os.ReadFile(nodeInitramfs)
	if err != nil {
		return fmt.Errorf("read the node's boot file (run make image first): %w", err)
	}
	// The kernel unpacks every archive in an initramfs in turn, and a later
	// file replaces an earlier one, so this is the image's boot file with
	// another /init.
	replacement, err := initArchive(gohost)
	if err != nil {
		return err
	}
	bootFile := filepath.Join(temp, upgradedInitramfs)
	err = os.WriteFile(bootFile, append(original, replacement...), 0600)
	if err != nil {
		return err
	}

	type result struct {
		GoHost    string `json:"gohost"`
		Previous  string `json:"previous"`
		Restarted bool   `json:"restarted"`
	}
	upgrade := func() (result, error) {
		output, err := c.upgradeLocal(nodeKernel, bootFile, "--json")
		if err != nil {
			return result{}, err
		}
		var results []result
		err = json.Unmarshal(output, &results)
		if err != nil || len(results) != 1 {
			return result{}, fmt.Errorf("read ghost upgrade's output %q: %v", bytes.TrimSpace(output), err)
		}
		return results[0], nil
	}
	first, err := upgrade()
	if err != nil {
		return err
	}
	if !first.Restarted || first.GoHost != want || first.Previous == want || first.Previous == "" {
		return fmt.Errorf("the node runs GoHost %q after %q, want %q: %+v", first.GoHost, first.Previous, want, first)
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	// The same boot file again is nothing to do.
	second, err := upgrade()
	if err != nil {
		return err
	}
	if second.Restarted || second.GoHost != want {
		return fmt.Errorf("a second upgrade to the same boot file: %+v", second)
	}
	return nil
}

// upgradeKernel replaces the kernel on the running node with another one, sent
// with the boot file upgradeGoHost made, so GoHost stays the same, and checks that the node restarted from it with its release still running.
// The other kernel is the image's with padding after it, which GRUB loads
// and the kernel never reads, so it boots as the image's does without a
// second kernel build.
func (c *checker) upgradeKernel(current, previous string) error {
	original, err := os.ReadFile(nodeKernel)
	if err != nil {
		return fmt.Errorf("read the node's kernel (run make image first): %w", err)
	}
	kernel := append(original, make([]byte, 4096)...)
	copy(kernel[len(original):], "check-deploy "+c.nonce)
	sum := sha256.Sum256(kernel)
	want := hex.EncodeToString(sum[:])
	path := filepath.Join(filepath.Dir(c.ghost), upgradedKernel)
	err = os.WriteFile(path, kernel, 0600)
	if err != nil {
		return err
	}

	type result struct {
		GoHost         string `json:"gohost"`
		Kernel         string `json:"kernel"`
		PreviousKernel string `json:"previous_kernel"`
		Restarted      bool   `json:"restarted"`
	}
	upgrade := func() (result, error) {
		output, err := c.upgradeLocal(path, filepath.Join(filepath.Dir(c.ghost), upgradedInitramfs), "--json")
		if err != nil {
			return result{}, err
		}
		var results []result
		err = json.Unmarshal(output, &results)
		if err != nil || len(results) != 1 {
			return result{}, fmt.Errorf("read ghost upgrade's output %q: %v", bytes.TrimSpace(output), err)
		}
		return results[0], nil
	}
	before, err := c.status()
	if err != nil {
		return err
	}
	sum = sha256.Sum256(original)
	if before.Kernel != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("the node reports kernel %q, not the image's %x", before.Kernel, sum)
	}
	if before.KernelRelease == "" {
		return errors.New("the node does not report its kernel's release")
	}
	first, err := upgrade()
	if err != nil {
		return err
	}
	if !first.Restarted || first.Kernel != want || first.PreviousKernel == want || first.PreviousKernel == "" {
		return fmt.Errorf("the node booted kernel %q after %q, want %q: %+v", first.Kernel, first.PreviousKernel, want, first)
	}
	if first.GoHost != before.GoHost {
		return fmt.Errorf("a kernel upgrade changed GoHost from %q to %q", before.GoHost, first.GoHost)
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	// The same kernel again is nothing to do.
	second, err := upgrade()
	if err != nil {
		return err
	}
	if second.Restarted || second.Kernel != want {
		return fmt.Errorf("a second upgrade to the same kernel: %+v", second)
	}
	return nil
}

// failGoHostUpgrade sends a boot file whose /init cannot run, with the kernel
// upgradeKernel made, so the kernel panics and restarts, and checks that the
// node falls back to the kernel and boot file it had, with its release running.
func (c *checker) failGoHostUpgrade(current, previous string) error {
	original, err := os.ReadFile(nodeInitramfs)
	if err != nil {
		return fmt.Errorf("read the node's boot file (run make image first): %w", err)
	}
	broken, err := initArchive([]byte("not an executable\n"))
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(c.ghost), "initramfs-broken.cpio.gz")
	err = os.WriteFile(path, append(original, broken...), 0600)
	if err != nil {
		return err
	}
	before, err := c.status()
	if err != nil {
		return err
	}
	_, err = c.upgradeLocal(filepath.Join(filepath.Dir(c.ghost), upgradedKernel), path)
	if err == nil || !strings.Contains(err.Error(), "fell back") {
		return fmt.Errorf("ghost upgrade did not report the fallback: %v", err)
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	after, err := c.status()
	if err != nil {
		return err
	}
	if after.Initramfs != before.Initramfs || after.GoHost != before.GoHost || after.Kernel != before.Kernel {
		return fmt.Errorf("the node runs GoHost %q from %q, where it ran %q from %q", after.GoHost, after.Initramfs, before.GoHost, before.Initramfs)
	}
	return nil
}

// restartNode restarts the node with ghost restart, and checks that it comes
// back with its release running and says how long each stage took. It
// returns how long the node was away, in seconds.
func (c *checker) restartNode(current, previous string) (float64, error) {
	output, err := c.run("restart", "--host", hostName, "--timeout", upgradeTimeout, "--json")
	if err != nil {
		return 0, err
	}
	var results []struct {
		Times struct {
			Total    int64 `json:"total_ms"`
			Stopping int64 `json:"stopping_ms"`
			Kernel   int64 `json:"kernel_ms"`
		} `json:"times"`
	}
	err = json.Unmarshal(output, &results)
	if err != nil || len(results) != 1 {
		return 0, fmt.Errorf("read ghost restart's output %q: %v", bytes.TrimSpace(output), err)
	}
	times := results[0].Times
	if times.Total <= 0 || times.Stopping <= 0 || times.Kernel <= 0 {
		return 0, fmt.Errorf("ghost restart gave no times for the stages of the restart: %s", bytes.TrimSpace(output))
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return 0, err
	}
	return float64(times.Total) / 1000, nil
}

// expectAfterRestart waits for the app on a node that has just restarted,
// and checks it runs current with previous kept.
func (c *checker) expectAfterRestart(current, previous string) error {
	// The deploy API answers a moment before the app does.
	quiet := *c
	quiet.log = io.Discard
	deadline := time.Now().Add(bootTimeout)
	for {
		_, err := quiet.appVersion()
		if err == nil || time.Now().After(deadline) {
			break
		}
		err = c.pause(200 * time.Millisecond)
		if err != nil {
			return err
		}
	}
	err := errors.Join(c.expect(current, previous, "active"), c.expectReleases(current, previous))
	if err != nil {
		return fmt.Errorf("after the restart: %w", err)
	}
	return nil
}

// initArchive returns a compressed cpio archive, in the kernel's newc
// format, holding executable as /init.
func initArchive(executable []byte) ([]byte, error) {
	return fileArchive("init", 0100755, executable)
}

// fileArchive returns a compressed cpio archive, in the kernel's newc
// format, holding one file.
func fileArchive(path string, fileMode uint32, contents []byte) ([]byte, error) {
	var archive bytes.Buffer
	entry := func(name string, mode uint32, data []byte) {
		links := 0
		if name != "TRAILER!!!" {
			links = 1
		}
		// The fields are the inode, mode, owner, group, links, time, size,
		// two device numbers twice over, the name's length with its
		// terminator, and an unused checksum.
		fmt.Fprintf(&archive, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			0, mode, 0, 0, links, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		archive.WriteString(name)
		archive.WriteByte(0)
		// The header with its name, and the data, each end on 4 bytes.
		for archive.Len()%4 != 0 {
			archive.WriteByte(0)
		}
		archive.Write(data)
		for archive.Len()%4 != 0 {
			archive.WriteByte(0)
		}
	}
	entry(path, fileMode, contents)
	entry("TRAILER!!!", 0, nil)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := writer.Write(archive.Bytes())
	if err != nil {
		return nil, err
	}
	err = writer.Close()
	if err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}
