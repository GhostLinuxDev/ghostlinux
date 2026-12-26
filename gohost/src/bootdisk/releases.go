//go:build linux

package bootdisk

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Root is the boot disk's release store. Only root can reach it.
const Root = "/run/private/releases"

const Services = Root + "/services"

// Find returns the GOHOST partition, which holds a node's releases, key
// and settings, or "" for an image booted with no disk. Attached volumes are
// reserved for app data and are never used here.
func Find() (string, error) {
	devices, err := filepath.Glob("/run/dev/*")
	if err != nil {
		return "", err
	}
	found := ""
	for _, device := range devices {
		_, label, _, ok := ext4Identity(device)
		if !ok || label != "GOHOST" {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("found multiple GOHOST partitions for the release store")
		}
		found = device
	}
	return found, nil
}

func ext4Identity(device string) (uuid, label string, state byte, ok bool) {
	info, err := os.Stat(device)
	if err != nil || info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice {
		return "", "", 0, false
	}
	f, err := os.Open(device)
	if err != nil {
		return "", "", 0, false
	}
	defer f.Close()
	var superblock [136]byte
	if _, err := f.ReadAt(superblock[:], 1024); err != nil {
		return "", "", 0, false
	}
	if superblock[56] != 0x53 || superblock[57] != 0xef {
		return "", "", 0, false
	}
	raw := hex.EncodeToString(superblock[104:120])
	uuid = strings.Join([]string{raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]}, "-")
	return uuid, strings.TrimRight(string(superblock[120:136]), "\x00"), superblock[58], true
}

func LogVolumes() {
	devices, err := filepath.Glob("/run/dev/*")
	if err != nil {
		log.Printf("GoHost storage: list block devices: %v", err)
		return
	}
	for _, device := range devices {
		if uuid, label, _, ok := ext4Identity(device); ok {
			log.Printf("GoHost storage: %s UUID=%s label=%q", filepath.Base(device), uuid, label)
		}
	}
}

// Mount mounts the store. The selected release is checked when it is
// started, so a bad selection leaves the store usable for recovery.
func Mount(device string) error {
	growPartition(device)
	err := syscall.Mount(device, Root, "ext4", syscall.MS_NODEV|syscall.MS_NOSUID, "")
	if err != nil {
		return fmt.Errorf("mount release store: %w", err)
	}
	storeMounted = true
	// Each app process mounts its own release at /app in a private mount
	// namespace. PID 1 must not mount one here: once that release is pruned,
	// /app would sit on a deleted directory and later mounts onto it fail.
	for _, dir := range []string{filepath.Join(Root, "releases"), Services} {
		err = os.Mkdir(dir, 0755)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("invalid release directory %s", dir)
		}
	}
	growFilesystem(device, Root, "the boot disk")
	return nil
}

// storeMounted is set once the boot disk is mounted at Root.
var storeMounted bool

func Mounted() bool { return storeMounted }

// Close leaves the boot disk clean before the node stops. GRUB
// reads the disk without replaying the ext4 journal, so a boot file that is
// only in the journal would be invisible to it at the next boot. Call it
// after the app and the services have stopped.
func Close() {
	closeVolumes()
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
	unmount(Root, "the boot disk", syscall.MS_NODEV|syscall.MS_NOSUID)
}

func unmount(target, name string, flags uintptr) {
	err := syscall.Mount("", target, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|flags, "")
	if err != nil {
		log.Printf("GoHost init: make %s read-only: %v", name, err)
	}
	err = syscall.Unmount(target, 0)
	if err != nil {
		log.Printf("GoHost init: unmount %s: %v", name, err)
	}
}
