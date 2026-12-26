//go:build linux

package bootdisk

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// The ioctls that grow the boot disk and volumes.
const (
	// blkGetSize64 gives a block device's size in bytes.
	blkGetSize64 = 0x80081272
	// blkRRPart asks the kernel to read a disk's partition table again.
	blkRRPart = 0x125f
	// ext4ResizeFS grows a mounted ext4 filesystem to a block count.
	ext4ResizeFS = 0x40086610
)

// Grow GOHOST before mounting. A failed resize must still allow boot.
func growPartition(partition string) {
	err := tryGrowPartition(partition)
	if err != nil {
		log.Printf("GoHost storage: could not grow the boot disk's partition: %v", err)
	}
}

func tryGrowPartition(partition string) error {
	name, err := ParentDisk(filepath.Base(partition))
	if err != nil {
		return err
	}
	disk := filepath.Join(filepath.Dir(partition), name)
	partitionBytes, err := deviceSize(partition)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(disk, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	diskBytes, err := ioctlSize(f)
	if err != nil {
		return fmt.Errorf("size of %s: %w", disk, err)
	}
	sector0 := make([]byte, SectorSize)
	_, err = f.ReadAt(sector0, 0)
	if err != nil {
		return fmt.Errorf("read the partition table: %w", err)
	}
	grown, sectors, changed, err := Grow(sector0, partitionBytes/SectorSize, diskBytes/SectorSize)
	if err != nil || !changed {
		return err
	}
	_, err = f.WriteAt(grown, 0)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return fmt.Errorf("write the partition table: %w", err)
	}
	log.Printf("GoHost storage: grew the boot disk's partition from %s to %s", mib(partitionBytes), mib(sectors*SectorSize))
	// Reread the table before opening the disk or wait until next boot.
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkRRPart, 0)
	if errno != 0 {
		return fmt.Errorf("the kernel takes the new partition at the next boot: %w", errno)
	}
	return nil
}

// Resize failures leave the mounted filesystem usable.
func growFilesystem(device, target, name string) {
	from, to, err := growExt4(device, target)
	if err != nil {
		log.Printf("GoHost storage: could not grow %s's filesystem: %v", name, err)
		return
	}
	if to > from {
		log.Printf("GoHost storage: grew %s's filesystem from %s to %s", name, mib(from), mib(to))
	}
}

// growExt4 expands the mounted filesystem in place and returns its old and new
// sizes in bytes.
func growExt4(device, mount string) (from, to uint64, err error) {
	deviceBytes, err := deviceSize(device)
	if err != nil {
		return 0, 0, err
	}
	f, err := os.Open(device)
	if err != nil {
		return 0, 0, err
	}
	superblock := make([]byte, 1024)
	_, err = f.ReadAt(superblock, 1024)
	f.Close()
	if err != nil {
		return 0, 0, fmt.Errorf("read the ext4 superblock: %w", err)
	}
	blocks, blockSize, err := Blocks(superblock)
	if err != nil {
		return 0, 0, err
	}
	want := deviceBytes / blockSize
	if want <= blocks {
		return blocks * blockSize, blocks * blockSize, nil
	}
	dir, err := os.Open(mount)
	if err != nil {
		return 0, 0, err
	}
	defer dir.Close()
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dir.Fd(), ext4ResizeFS, uintptr(unsafe.Pointer(&want)))
	if errno != 0 {
		return 0, 0, fmt.Errorf("resize from %d to %d blocks: %w", blocks, want, errno)
	}
	return blocks * blockSize, want * blockSize, nil
}

// deviceSize returns the size of the block device at path, in bytes.
func deviceSize(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	size, err := ioctlSize(f)
	if err != nil {
		return 0, fmt.Errorf("size of %s: %w", path, err)
	}
	return size, nil
}

func ioctlSize(f *os.File) (uint64, error) {
	var size uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0, errno
	}
	return size, nil
}

// mib gives a size in bytes as MiB.
func mib(size uint64) string {
	return fmt.Sprintf("%.0f MiB", float64(size)/(1<<20))
}
