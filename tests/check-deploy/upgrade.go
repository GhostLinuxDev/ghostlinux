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
	"time"
)

const (
	// nodeInitramfs is the release's boot file, with no key list, which make
	// image builds. The node under test, booted from the private image, keeps
	// its key lists on its boot disk, so it trusts the same keys after it.
	nodeInitramfs = "output/initramfs-node.cpio.gz"
	// nodeKernel is the kernel in the image under test.
	nodeKernel = "output/bzImage"
	// upgradeTimeout is how long the node has to take a kernel and boot
	// file, stop, restart and answer again.
	upgradeTimeout = "30s"
)

// upgradeSystem replaces the kernel and GoHost on the running node together,
// with ghost upgrade --local, and checks that the node restarted on both with
// its release still running. The node's status names the GoHost executable
// it runs and the kernel it booted, so this shows that GRUB loaded the new
// files and not the ones they replaced. Sending the same pair again is
// nothing to do. checkUpdates tries a pair that cannot boot.
func (c *checker) upgradeSystem(current, previous string) error {
	temp := filepath.Dir(c.ghost.Path)
	executable := filepath.Join(temp, "gohost")
	// A build ID of its own makes this executable differ from the image's.
	build := exec.CommandContext(c.ctx, "go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid=check-deploy-"+c.nonce, "-o", executable, "./gohost/init")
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
	originalBoot, err := os.ReadFile(nodeInitramfs)
	if err != nil {
		return fmt.Errorf("read the node's boot file (run make image first): %w", err)
	}
	originalKernel, err := os.ReadFile(nodeKernel)
	if err != nil {
		return fmt.Errorf("read the node's kernel (run make image first): %w", err)
	}
	// The kernel unpacks every archive in an initramfs in turn, and a later
	// file replaces an earlier one, so this is the image's boot file with
	// another /gohost behind the /init symlink.
	replacement, err := initArchive(gohost)
	if err != nil {
		return err
	}
	bootFile := filepath.Join(temp, "initramfs-upgrade.cpio.gz")
	err = os.WriteFile(bootFile, append(originalBoot, replacement...), 0600)
	if err != nil {
		return err
	}
	// The other kernel is the image's with padding after it, which GRUB
	// loads and the kernel never reads, so it boots as the image's does
	// without a second kernel build.
	kernel := append(originalKernel, make([]byte, 4096)...)
	copy(kernel[len(originalKernel):], "check-deploy "+c.nonce)
	kernelFile := filepath.Join(temp, "bzImage-upgrade")
	err = os.WriteFile(kernelFile, kernel, 0600)
	if err != nil {
		return err
	}
	wantGoHost, wantKernel := sha256.Sum256(gohost), sha256.Sum256(kernel)

	before, err := c.status()
	if err != nil {
		return err
	}
	imageKernel := sha256.Sum256(originalKernel)
	if before.Kernel != hex.EncodeToString(imageKernel[:]) {
		return fmt.Errorf("the node reports kernel %q, not the image's %x", before.Kernel, imageKernel)
	}
	if before.KernelRelease == "" {
		return errors.New("the node does not report its kernel's release")
	}

	return c.upgradePair(current, previous, kernelFile, bootFile, wantGoHost, wantKernel, before)
}

// upgradePair checks the transition and verifies that a retry is a no-op.
func (c *checker) upgradePair(current, previous, kernelFile, bootFile string, wantGoHost, wantKernel [32]byte, before status) error {
	type result struct {
		GoHost         string `json:"gohost"`
		Previous       string `json:"previous"`
		Kernel         string `json:"kernel"`
		PreviousKernel string `json:"previous_kernel"`
		Restarted      bool   `json:"restarted"`
	}
	upgrade := func() (result, error) {
		output, err := c.run("upgrade", "--local", "--kernel", kernelFile, "--initramfs", bootFile,
			"--host", hostName, "--timeout", upgradeTimeout, "--json")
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
	if !first.Restarted || first.GoHost != hex.EncodeToString(wantGoHost[:]) || first.Previous != before.GoHost {
		return fmt.Errorf("the node runs GoHost %q after %q, want %x after %q", first.GoHost, first.Previous, wantGoHost, before.GoHost)
	}
	if first.Kernel != hex.EncodeToString(wantKernel[:]) || first.PreviousKernel != before.Kernel {
		return fmt.Errorf("the node booted kernel %q after %q, want %x after %q", first.Kernel, first.PreviousKernel, wantKernel, before.Kernel)
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	// The same pair again is nothing to do.
	second, err := upgrade()
	if err != nil {
		return err
	}
	if second.Restarted || second.GoHost != first.GoHost || second.Kernel != first.Kernel {
		return fmt.Errorf("a second upgrade to the same pair: %+v", second)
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
	want := []string{current}
	if previous != "" {
		want = append(want, previous)
	}
	err := errors.Join(c.expect(current, previous, "active"), c.expectReleases(want...))
	if err != nil {
		return fmt.Errorf("after the restart: %w", err)
	}
	return nil
}

// initArchive returns a compressed cpio archive, in the kernel's newc
// format, holding executable as /gohost.
func initArchive(executable []byte) ([]byte, error) {
	return fileArchive("gohost", 0100755, executable)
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
