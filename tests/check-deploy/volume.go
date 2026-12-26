package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// QEMU uses the volume name as the SCSI serial.
const volumeName = "volume-check"

// Simulate a provider expanding the disk beyond the filesystem.
const volumeGrowth = 16 << 20

// A missing volume must block startup. Retry with the attached volume and keep it
// in ghost.json for later deploys.
func (c *checker) checkVolumeMissing(running string) error {
	if c.volumeSource == "" {
		c.step("--  volume checks skipped: no -volume image")
		return nil
	}
	c.volume = "volume-missing"
	err := c.configure("", healthPath)
	if err != nil {
		return err
	}
	err = c.deployBuilt()
	if err == nil {
		return errors.New("a release whose host names a volume the node lacks was started")
	}
	if !strings.Contains(err.Error(), "volume-missing") {
		return fmt.Errorf("a release that names a missing volume failed without naming it: %w", err)
	}
	// Failed startup restores the previous release.
	state, err := c.status()
	if err != nil {
		return err
	}
	version, err := c.appVersion()
	if err != nil {
		return err
	}
	if state.Current != running || version != running || state.Volume != nil || !strings.Contains(state.Activation.Error, "volume-missing") {
		return fmt.Errorf("after the release that did not start: current %q, serving %q, volume %+v, activation %+v; want %q still running with no volume and an error naming the volume",
			state.Current, version, state.Volume, state.Activation, running)
	}
	c.step("ok  release whose host names a volume the node lacks did not start, and the error names it")

	// Only the volume changes, so the same release restarts with it.
	c.volume = volumeName
	err = c.configure("", healthPath)
	if err != nil {
		return err
	}
	err = c.deployBuilt()
	if err != nil {
		return fmt.Errorf("deploy the running release with the volume: %w", err)
	}
	state, err = c.status()
	if err != nil {
		return err
	}
	if state.Current != running || state.Activation.State != "active" || state.Volume == nil || state.Volume.Name != volumeName || state.Volume.Size == 0 {
		return fmt.Errorf("after naming the volume: current %q, activation %+v, volume %+v; want %q active on %s, with its size",
			state.Current, state.Activation, state.Volume, running, volumeName)
	}
	// Only filesystem growth can exceed the original disk size.
	if state.Volume.Size <= c.volumeSourceBytes {
		return fmt.Errorf("the volume's filesystem is %d bytes, on a disk of %d: it was not grown from the %d it was made with",
			state.Volume.Size, c.volumeSourceBytes+volumeGrowth, c.volumeSourceBytes)
	}
	c.step("ok  naming only a volume restarted the running release with it, grew its filesystem to fill its disk, %d MiB, and status reports it", state.Volume.Size>>20)
	return nil
}

// appData waits for the app to report what it found at /data.
func (c *checker) appData() (string, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		home, err := c.appHomeOn(c.httpsPort)
		if err == nil && home.Data != "" {
			return home.Data, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return "", err
			}
			return "", errors.New("the app has no /data")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The first writer at /data identifies the original release.
func (c *checker) checkVolume(first string) error {
	if c.volumeSource == "" {
		return nil
	}
	data, err := c.appData()
	if err != nil {
		return err
	}
	// The app keeps the SHA-256 of its executable, its own name for itself.
	want := fmt.Sprintf("owner=%d kept=%s", appUID, c.executableOf(first))
	if data != want {
		return fmt.Errorf("the app's /data reported %q, want %q", data, want)
	}
	c.volumeData = data
	c.step("ok  app found its volume at /data, as its own, and wrote to it")
	return nil
}

func (c *checker) checkVolumeAfterRestart() error {
	if c.volumeSource == "" {
		return nil
	}
	data, err := c.appData()
	if err != nil {
		return err
	}
	if data != c.volumeData {
		return fmt.Errorf("the app's /data reported %q after the restart, and %q before it", data, c.volumeData)
	}
	c.step("ok  app found what it wrote to its volume after a restart")
	return nil
}
