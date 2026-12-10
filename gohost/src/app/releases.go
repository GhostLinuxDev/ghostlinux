//go:build linux

package app

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// releaseMount is the boot disk's release store. Only root can reach it.
const releaseMount = "/run/private/releases"

var releaseID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// bootDisk returns the GOHOST partition, which holds a node's releases, key
// and settings, or "" for an image booted with no disk. Attached volumes are
// reserved for app data and are never used here.
func bootDisk() (string, error) {
	devices, err := filepath.Glob("/run/dev/*")
	if err != nil {
		return "", err
	}
	found := ""
	for _, device := range devices {
		if !isGoHostPartition(device) {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("found multiple GOHOST partitions for the release store")
		}
		found = device
	}
	return found, nil
}

func ext4Identity(device string) (uuid, label string, ok bool) {
	info, err := os.Stat(device)
	if err != nil || info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice {
		return "", "", false
	}
	f, err := os.Open(device)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	var superblock [136]byte
	if _, err := f.ReadAt(superblock[:], 1024); err != nil {
		return "", "", false
	}
	if superblock[56] != 0x53 || superblock[57] != 0xef {
		return "", "", false
	}
	raw := hex.EncodeToString(superblock[104:120])
	uuid = strings.Join([]string{raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]}, "-")
	return uuid, strings.TrimRight(string(superblock[120:136]), "\x00"), true
}

func logExt4Volumes() {
	devices, err := filepath.Glob("/run/dev/*")
	if err != nil {
		log.Printf("GoHost storage: list block devices: %v", err)
		return
	}
	for _, device := range devices {
		if uuid, label, ok := ext4Identity(device); ok {
			log.Printf("GoHost storage: %s UUID=%s label=%q", filepath.Base(device), uuid, label)
		}
	}
}

// useReleaseStore mounts the store. The selected release is checked when it is
// started, so a bad selection leaves the store usable for recovery.
func useReleaseStore(device string) error {
	err := syscall.Mount(device, releaseMount, "ext4", syscall.MS_NODEV|syscall.MS_NOSUID, "")
	if err != nil {
		return fmt.Errorf("mount release store: %w", err)
	}
	storeMounted = true
	// Each app process mounts its own release at /app in a private mount
	// namespace. PID 1 must not mount one here: once that release is pruned,
	// /app would sit on a deleted directory and later mounts onto it fail.
	releases := filepath.Join(releaseMount, "releases")
	err = os.Mkdir(releases, 0755)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create release directory: %w", err)
	}
	info, err := os.Lstat(releases)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("invalid release directory %s", releases)
	}
	// Each background service keeps its releases in a folder of its own here.
	err = os.Mkdir(servicesDir, 0755)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create services directory: %w", err)
	}
	// So does each helper.
	err = os.Mkdir(helpersDir, 0755)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create helpers directory: %w", err)
	}
	return nil
}

// storeMounted is set once the boot disk is mounted at releaseMount.
var storeMounted bool

// closeReleaseStore leaves the boot disk clean before the node stops. GRUB
// reads the disk without replaying the ext4 journal, so a boot file that is
// only in the journal would be invisible to it at the next boot. Call it
// after the app and the services have stopped.
func closeReleaseStore() {
	if !storeMounted {
		return
	}
	// The Let's Encrypt cache is a second mount of the same disk.
	err := syscall.Unmount("/run/private/tls", 0)
	if err != nil && err != syscall.EINVAL {
		log.Printf("GoHost init: unmount TLS cache: %v", err)
	}
	// Making the disk read-only empties the journal, even if a process in a
	// mount namespace of its own still holds the disk and keeps the unmount
	// below from closing it.
	err = syscall.Mount("", releaseMount, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NODEV|syscall.MS_NOSUID, "")
	if err != nil {
		log.Printf("GoHost init: make the boot disk read-only: %v", err)
	}
	err = syscall.Unmount(releaseMount, 0)
	if err != nil {
		log.Printf("GoHost init: unmount the boot disk: %v", err)
	}
}
