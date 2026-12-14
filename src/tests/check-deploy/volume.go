package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// volumeName is the name of the volume QEMU attaches to the node, which is
// the serial number of its disk, as a host makes a volume's name.
const volumeName = "volume-check"

// checkVolumeMissing deploys an app release that names a volume the node
// does not have, which must not start, and leaves the app's ghost.json naming
// the one it has, so every later release of the app does.
func (c *checker) checkVolumeMissing(running string) error {
	if c.volumeSource == "" {
		c.step("--  volume checks skipped: no -volume image")
		return nil
	}
	c.volume = "volume-missing"
	_, err := c.deploy("", healthPath)
	if err == nil {
		return errors.New("an app release that names a volume the node lacks was started")
	}
	if !strings.Contains(err.Error(), "volume-missing") {
		return fmt.Errorf("a release that names a missing volume failed without naming it: %w", err)
	}
	// The release was uploaded and then failed to start, so the node went
	// back to the one it was running.
	state, err := c.status()
	if err != nil {
		return err
	}
	version, err := c.appVersion()
	if err != nil {
		return err
	}
	if state.Current != running || version != running || !strings.Contains(state.Activation.Error, "volume-missing") {
		return fmt.Errorf("after the release that did not start: current %q, serving %q, activation %+v; want %q still running and an error naming the volume",
			state.Current, version, state.Activation, running)
	}
	c.step("ok  app release that names a volume the node lacks did not start, and the error names it")
	c.volume = volumeName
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

// checkVolume checks that the app whose release names the volume finds it
// at /data, as its own, and can write to it. first is the first release that
// named the volume the node has, and so the one that wrote to it.
func (c *checker) checkVolume(first string) error {
	if c.volumeSource == "" {
		return nil
	}
	data, err := c.appData()
	if err != nil {
		return err
	}
	want := fmt.Sprintf("owner=%d kept=%s", appUID, first)
	if data != want {
		return fmt.Errorf("the app's /data reported %q, want %q", data, want)
	}
	c.volumeData = data
	c.step("ok  app found its volume at /data, as its own, and wrote to it")
	return nil
}

// checkVolumeAfterRestart checks that what the app wrote to its volume is
// still there once the node has restarted.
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
