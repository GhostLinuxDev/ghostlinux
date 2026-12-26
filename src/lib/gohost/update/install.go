package update

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// install starts the staged release, checking its files again first, since
// they have sat on the disk.
func (c *Client) install() error {
	c.mu.Lock()
	staged := c.state.Staged
	c.mu.Unlock()
	if staged == nil {
		return nil
	}
	files := make(map[string][]byte, 2)
	manifest, err := c.readStaged(staged, files)
	if err != nil {
		c.mu.Lock()
		c.discardStaged()
		saveErr := saveState(c.Dir, c.state)
		c.mu.Unlock()
		return errors.Join(fmt.Errorf("the staged release %s was discarded: %w", staged.Version, err), saveErr)
	}
	return c.try(manifest, files)
}

// readStaged rechecks the saved manifest and both files before boot.
func (c *Client) readStaged(staged *Staged, files map[string][]byte) (*release.Manifest, error) {
	dir := filepath.Join(c.Dir, stagedDir)
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return nil, err
	}
	if release.HashFile(data) != staged.Manifest {
		return nil, errors.New("its manifest changed on the disk")
	}
	manifest, err := release.OpenManifest(data, c.Keyring)
	if err != nil {
		return nil, err
	}
	if manifest.Build != "" || manifest.Version != staged.Version {
		return nil, errors.New("its version does not match the staged release")
	}
	for _, name := range []string{KernelFile, InitramfsFile} {
		files[name], err = os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
	}
	return manifest, checkFiles(manifest, files)
}

func checkFiles(manifest *release.Manifest, files map[string][]byte) error {
	for _, name := range []string{KernelFile, InitramfsFile} {
		if err := manifest.Check(name, bytes.NewReader(files[name])); err != nil {
			return err
		}
	}
	return nil
}

// Push installs a release or a local build that ghost upgrade sent, as one
// fetched would be, apart from the channel: its manifest must be signed by a
// key that may sign releases, and the files must match it. A release must be
// newer than the one the node runs. A local build is taken whatever the node
// runs. It records the release or build as being tried, and returns its name,
// such as release 2026.12.4, if the caller may put the files in place and
// restart.
func (c *Client) Push(manifestData, kernel, initramfs []byte) (string, error) {
	manifest, err := release.OpenManifest(manifestData, c.Keyring)
	if err != nil {
		return "", err
	}
	err = checkFiles(manifest, map[string][]byte{KernelFile: kernel, InitramfsFile: initramfs})
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if manifest.Build == "" && !c.newer(manifest.Version) {
		running, _ := c.running()
		return "", fmt.Errorf("the node runs release %s, which is not older than %s", running, manifest.Version)
	}
	return manifest.Name(), c.recordTrying(manifest)
}

// try records the release as being tried and asks the node to boot it.
func (c *Client) try(manifest *release.Manifest, files map[string][]byte) error {
	version := manifest.Version
	c.mu.Lock()
	err := c.recordTrying(manifest)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("GoHost update: restarting to run release %s", version)
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.upgrade_started",
		Message:    "Restarting to run release " + version.String(),
		Attributes: events.Attributes(map[string]any{"version": version.String()})})
	err = c.Try(files[KernelFile], files[InitramfsFile])
	if err != nil {
		// The node did not restart, so it is not trying the release.
		c.mu.Lock()
		c.state.Trying = nil
		saveErr := saveState(c.Dir, c.state)
		c.mu.Unlock()
		return errors.Join(err, saveErr)
	}
	return nil
}

// recordTrying uses the hashes checkFiles verified before taking the lock.
func (c *Client) recordTrying(manifest *release.Manifest) error {
	kernel, _ := manifest.File(KernelFile)
	initramfs, _ := manifest.File(InitramfsFile)
	c.state.Trying = &Installed{Version: manifest.Version, Build: manifest.Build, Kernel: kernel.SHA256, Initramfs: initramfs.SHA256}
	return saveState(c.Dir, c.state)
}

// discardStaged forgets the staged release and removes its files.
func (c *Client) discardStaged() {
	c.state.Staged = nil
	for _, name := range []string{KernelFile, InitramfsFile, manifestFile} {
		err := os.Remove(filepath.Join(c.Dir, stagedDir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("GoHost update: remove the staged %s: %v", name, err)
		}
	}
}
