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

// Find returns the GOHOST partition or "" on diskless boots.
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

// Mount defers validation so recovery can use a store with a bad selection.
func Mount(device string) error {
	growPartition(device)
	err := syscall.Mount(device, Root, "ext4", syscall.MS_NODEV|syscall.MS_NOSUID, "")
	if err != nil {
		return fmt.Errorf("mount release store: %w", err)
	}
	storeMounted = true
	// Mount /app only inside each process's namespace. A PID 1 mount would
	// point at a deleted directory after pruning and break later mounts.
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

// Close flushes the boot disk after workloads stop. GRUB cannot replay the ext4
// journal to find pending boot files.
func Close() {
	closeVolumes()
	if !storeMounted {
		return
	}
	// Remount read-only to flush the journal even if another namespace keeps
	// the disk mounted.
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
