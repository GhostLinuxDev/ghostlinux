//go:build linux

package bootdisk

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

// Only root sees all volumes. Each release sees its own at /data.
const volumesDir = "/run/private/volumes"

// VolumeFlags keep a volume for data: nothing on it runs or gains privileges.
const VolumeFlags = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC

// mountedVolumes are the volumes mounted under volumesDir.
var mountedVolumes struct {
	mu    sync.Mutex
	names map[string]bool
}

// VolumePath returns the host mount path or "" for no volume.
func VolumePath(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if !apprelease.ValidName(name) {
		return "", fmt.Errorf("invalid volume name %q", name)
	}
	return filepath.Join(volumesDir, name), nil
}

// MountVolume skips empty selections. The first app or service to claim a
// root-owned volume takes ownership of its top directory only. Reject other owners
// to isolate data across releases and nodes.
func MountVolume(name string, uid int) (string, error) {
	if name == "" {
		return "", nil
	}
	target, err := VolumePath(name)
	if err != nil {
		return "", err
	}
	mountedVolumes.mu.Lock()
	defer mountedVolumes.mu.Unlock()
	if !mountedVolumes.names[name] {
		device, err := volumeDevice(name)
		if err != nil {
			return "", err
		}
		err = checkVolumeFilesystem(device)
		if err != nil {
			return "", fmt.Errorf("volume %s: %w", name, err)
		}
		err = os.MkdirAll(target, 0700)
		if err != nil {
			return "", err
		}
		err = syscall.Mount(device, target, "ext4", VolumeFlags, "")
		if err != nil {
			return "", fmt.Errorf("mount volume %s: %w", name, err)
		}
		if mountedVolumes.names == nil {
			mountedVolumes.names = map[string]bool{}
		}
		mountedVolumes.names[name] = true
		log.Printf("GoHost storage: mounted volume %s, %s", name, filepath.Base(device))
		growFilesystem(device, target, "volume "+name)
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", fmt.Errorf("volume %s: %w", name, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("volume %s: cannot read its owner", name)
	}
	switch int(stat.Uid) {
	case uid:
	case 0:
		err = os.Chown(target, uid, uid)
		if err != nil {
			return "", fmt.Errorf("give volume %s to user %d: %w", name, uid, err)
		}
		log.Printf("GoHost storage: volume %s was new, and now belongs to user %d", name, uid)
	default:
		return "", fmt.Errorf("volume %s belongs to user %d, and this release runs as user %d: a volume belongs to one app or one service", name, stat.Uid, uid)
	}
	return name, nil
}

// Match SCSI identifiers because names like sda depend on discovery order.
func volumeDevice(name string) (string, error) {
	devices, err := filepath.Glob("/run/dev/sd*")
	if err != nil {
		return "", err
	}
	found := ""
	var seen []string
	for _, device := range devices {
		// A whole disk, such as sda or sdaa, and not a partition of one.
		last := device[len(device)-1]
		if last >= '0' && last <= '9' {
			continue
		}
		names, err := diskNames(device)
		if err != nil {
			seen = append(seen, fmt.Sprintf("%s: %v", filepath.Base(device), err))
			continue
		}
		if !slices.Contains(names, name) {
			seen = append(seen, fmt.Sprintf("%s is called %q", filepath.Base(device), strings.Join(names, `", "`)))
			continue
		}
		if found != "" {
			return "", fmt.Errorf("two attached disks, %s and %s, are both called %s", filepath.Base(found), filepath.Base(device), name)
		}
		found = device
	}
	if found == "" {
		if len(seen) == 0 {
			return "", fmt.Errorf("the host names the volume %s, which is not attached to this node: it has no SCSI disks", name)
		}
		return "", fmt.Errorf("the host names the volume %s, which is not attached to this node: %s", name, strings.Join(seen, "; "))
	}
	return found, nil
}

// Require ext4 without recorded errors. Mount replays an unclean journal, but
// nodes cannot format disks or run fsck.
func checkVolumeFilesystem(device string) error {
	_, _, state, ok := ext4Identity(device)
	if !ok {
		return errors.New("the disk is not formatted as ext4, on the whole disk with no partitions, as its host offers to do")
	}
	// Bit 1 of s_state at offset 58 indicates filesystem errors.
	const errorsFound = 2
	if state&errorsFound != 0 {
		return errors.New("its filesystem has recorded errors: attach it to a machine with e2fsck and check it")
	}
	return nil
}

// Close volumes only after all workloads stop.
func closeVolumes() {
	mountedVolumes.mu.Lock()
	defer mountedVolumes.mu.Unlock()
	for name := range mountedVolumes.names {
		target := filepath.Join(volumesDir, name)
		unmount(target, "volume "+name, VolumeFlags)
		delete(mountedVolumes.names, name)
	}
}

// sgIO mirrors Linux's 64-bit sg_io_hdr for SG_IO.
type sgIO struct {
	interfaceID    int32
	dxferDirection int32
	cmdLen         uint8
	mxSbLen        uint8
	iovecCount     uint16
	dxferLen       uint32
	dxferp         unsafe.Pointer
	cmdp           unsafe.Pointer
	sbp            unsafe.Pointer
	timeout        uint32
	flags          uint32
	packID         int32
	usrPtr         unsafe.Pointer
	status         uint8
	maskedStatus   uint8
	msgStatus      uint8
	sbLenWr        uint8
	hostStatus     uint16
	driverStatus   uint16
	resid          int32
	duration       uint32
	info           uint32
}

// Without udev or /sys, query SCSI directly for the serial or device names.
func diskNames(device string) ([]string, error) {
	f, err := os.Open(device)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	page, serialErr := scsiInquiry(f, 0x80)
	if serialErr == nil {
		serial, ok := unitSerial(page)
		if ok {
			return []string{serial}, nil
		}
	}
	page, err = scsiInquiry(f, 0x83)
	if err != nil {
		if serialErr != nil {
			return nil, fmt.Errorf("the disk gave neither a serial number (%v) nor its identification (%v)", serialErr, err)
		}
		return nil, fmt.Errorf("the disk gave no serial number, nor its identification (%v)", err)
	}
	names := deviceNames(page)
	if len(names) == 0 {
		return nil, errors.New("the disk has no serial number, and no name in its identification")
	}
	return names, nil
}

// scsiInquiry reads a SCSI Vital Product Data page.
func scsiInquiry(f *os.File, pageCode byte) ([]byte, error) {
	const (
		sgIOCommand   = 0x2285
		fromDevice    = -3
		inquiry       = 0x12
		vitalPage     = 0x01
		timeoutMillis = 5000
	)
	var page [255]byte
	var sense [32]byte
	command := [6]byte{inquiry, vitalPage, pageCode, 0, byte(len(page)), 0}
	request := sgIO{
		interfaceID:    'S',
		dxferDirection: fromDevice,
		cmdLen:         uint8(len(command)),
		mxSbLen:        uint8(len(sense)),
		dxferLen:       uint32(len(page)),
		dxferp:         unsafe.Pointer(&page[0]),
		cmdp:           unsafe.Pointer(&command[0]),
		sbp:            unsafe.Pointer(&sense[0]),
		timeout:        timeoutMillis,
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), sgIOCommand, uintptr(unsafe.Pointer(&request)))
	runtime.KeepAlive(&page)
	runtime.KeepAlive(&command)
	runtime.KeepAlive(&sense)
	if errno != 0 {
		return nil, errno
	}
	if request.status != 0 || request.hostStatus != 0 || request.driverStatus != 0 {
		return nil, fmt.Errorf("page %#x refused, status %#x", pageCode, request.status)
	}
	answered := len(page) - int(request.resid)
	if answered <= 0 || answered > len(page) {
		return nil, fmt.Errorf("page %#x empty", pageCode)
	}
	return page[:answered], nil
}

// VolumeSpace reports mounted capacity and owner-available space in bytes.
func VolumeSpace(name string) (int64, int64, bool) {
	mountedVolumes.mu.Lock()
	mounted := mountedVolumes.names[name]
	mountedVolumes.mu.Unlock()
	if !mounted {
		return 0, 0, false
	}
	var stat syscall.Statfs_t
	err := syscall.Statfs(filepath.Join(volumesDir, name), &stat)
	if err != nil {
		return 0, 0, false
	}
	return int64(stat.Blocks) * stat.Bsize, int64(stat.Bavail) * stat.Bsize, true
}
