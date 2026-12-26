//go:build linux

package app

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

// volumesDir holds each attached volume GoHost has mounted, by its name.
// Only root can reach it: a release sees its own volume at /data.
const volumesDir = "/run/private/volumes"

// dataDir is where a release finds the volume it names.
const dataDir = "data"

// volumeFlags keep a volume for data: nothing on it runs or gains privileges.
const volumeFlags = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC

// mountedVolumes are the volumes mounted under volumesDir.
var mountedVolumes struct {
	mu    sync.Mutex
	names map[string]bool
}

// useVolume mounts the attached volume called name, unless it is mounted
// already, for the release that runs as uid, and returns where. GoHost mounts
// no disk that a signed release did not name.
//
// A volume belongs to one user: the app's, or one service's, which comes
// from the service's name and so is the same on every node. A new volume's
// top folder is root's, and is given to the first user to name the volume.
// Nothing below it is changed. A volume whose top folder is another user's
// is refused, so one release never gets another's data.
func useVolume(name string, uid int) (string, error) {
	if !apprelease.ValidName(name) {
		return "", fmt.Errorf("invalid volume name %q", name)
	}
	target := filepath.Join(volumesDir, name)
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
		err = syscall.Mount(device, target, "ext4", volumeFlags, "")
		if err != nil {
			return "", fmt.Errorf("mount volume %s: %w", name, err)
		}
		if mountedVolumes.names == nil {
			mountedVolumes.names = map[string]bool{}
		}
		mountedVolumes.names[name] = true
		log.Printf("GoHost storage: mounted volume %s, %s", name, filepath.Base(device))
		growVolume(name, device, target)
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
	return target, nil
}

// growVolume grows a volume's filesystem to fill its disk once it is
// mounted, as a host lets a volume be made larger but leaves its filesystem
// as it was. A volume made larger while it is attached may not be seen
// until the node restarts, as the kernel reads a disk's size when it finds
// it. A failure leaves the filesystem as it was, and the release still
// starts with its data.
func growVolume(name, device, target string) {
	from, to, err := growExt4(device, target)
	if err != nil {
		log.Printf("GoHost storage: could not grow volume %s's filesystem: %v", name, err)
		return
	}
	if to > from {
		log.Printf("GoHost storage: grew volume %s's filesystem from %s to %s", name, mib(from), mib(to))
	}
}

// volumeDevice returns the SCSI disk called name, by its serial number or
// its device identification, which is how a host names an attached volume. The device's own name, such as sda,
// says nothing: it is only the order the disks were found in.
func volumeDevice(name string) (string, error) {
	devices, err := filepath.Glob("/run/dev/sd*")
	if err != nil {
		return "", err
	}
	found := ""
	// seen says what each disk is called, for the error when none is the
	// volume.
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

// checkVolumeFilesystem refuses a disk that is not ext4, as a node never
// formats one, and one whose filesystem has recorded errors, which needs a
// check that a node cannot run. A filesystem that was not unmounted cleanly
// is fine: mounting it replays its journal.
func checkVolumeFilesystem(device string) error {
	_, _, ok := ext4Identity(device)
	if !ok {
		return errors.New("the disk is not formatted as ext4, on the whole disk with no partitions, as its host offers to do")
	}
	f, err := os.Open(device)
	if err != nil {
		return err
	}
	defer f.Close()
	// s_state is at offset 58 of the superblock, which starts at 1024. Its
	// second bit says that errors were found.
	var state [2]byte
	_, err = f.ReadAt(state[:], 1024+58)
	if err != nil {
		return err
	}
	const errorsFound = 2
	if state[0]&errorsFound != 0 {
		return errors.New("its filesystem has recorded errors: attach it to a machine with e2fsck and check it")
	}
	return nil
}

// closeVolumes leaves every volume clean before the node stops. Call it
// after the app and the services have stopped.
func closeVolumes() {
	mountedVolumes.mu.Lock()
	defer mountedVolumes.mu.Unlock()
	for name := range mountedVolumes.names {
		target := filepath.Join(volumesDir, name)
		// As for the boot disk: read-only empties the journal even if a
		// process in a mount namespace of its own still holds the volume.
		err := syscall.Mount("", target, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|volumeFlags, "")
		if err != nil {
			log.Printf("GoHost init: make volume %s read-only: %v", name, err)
		}
		err = syscall.Unmount(target, 0)
		if err != nil {
			log.Printf("GoHost init: unmount volume %s: %v", name, err)
		}
		delete(mountedVolumes.names, name)
	}
}

// sgIO is the kernel's struct sg_io_hdr, for the SG_IO ioctl, on a 64-bit
// machine.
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

// diskNames returns what the SCSI disk at device is called: its serial
// number, or, from a disk that gives none, as DigitalOcean's volumes give
// none, the names in its device identification. The node has no udev and
// mounts no /sys, so it asks the disk itself.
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

// scsiInquiry asks the SCSI disk f for one of its Vital Product Data pages,
// with an INQUIRY, and returns the page.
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

// volumeSpace returns the size and free space of the volume called name, in
// bytes, if GoHost has mounted it. Free counts what the volume's owner can
// still write.
func volumeSpace(name string) (int64, int64, bool) {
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
