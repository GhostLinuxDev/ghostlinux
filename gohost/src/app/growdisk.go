//go:build linux

package app

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
)

// The ioctls that grow the boot disk.
const (
	// blkGetSize64 gives a block device's size in bytes.
	blkGetSize64 = 0x80081272
	// blkRRPart asks the kernel to read a disk's partition table again.
	blkRRPart = 0x125f
	// ext4ResizeFS grows a mounted ext4 filesystem to a block count.
	ext4ResizeFS = 0x40086610
)

// growPartition grows the GOHOST partition into the rest of the disk, up to
// bootdisk.Target, before it is mounted. The image is a small disk, and a
// node's own is larger. It does nothing once the partition is that large, and
// a failure leaves the partition as it was, so the node boots either way.
func growPartition(partition string) {
	err := tryGrowPartition(partition)
	if err != nil {
		log.Printf("GoHost storage: could not grow the boot disk's partition: %v", err)
	}
}

func tryGrowPartition(partition string) error {
	name, err := bootdisk.ParentDisk(filepath.Base(partition))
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
	sector0 := make([]byte, bootdisk.SectorSize)
	_, err = f.ReadAt(sector0, 0)
	if err != nil {
		return fmt.Errorf("read the partition table: %w", err)
	}
	grown, sectors, changed, err := bootdisk.Grow(sector0, partitionBytes/bootdisk.SectorSize, diskBytes/bootdisk.SectorSize)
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
	log.Printf("GoHost storage: grew the boot disk's partition from %s to %s", mib(partitionBytes), mib(sectors*bootdisk.SectorSize))
	// Nothing on the disk is open yet, so the kernel can read the table
	// again now. If it cannot, it reads it at the next boot.
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkRRPart, 0)
	if errno != 0 {
		return fmt.Errorf("the kernel takes the new partition at the next boot: %w", errno)
	}
	return nil
}

// growFilesystem grows the mounted boot disk's ext4 filesystem to fill its
// partition. It does nothing once the filesystem fills it.
func growFilesystem(partition string) {
	err := tryGrowFilesystem(partition)
	if err != nil {
		log.Printf("GoHost storage: could not grow the boot disk's filesystem: %v", err)
	}
}

func tryGrowFilesystem(partition string) error {
	partitionBytes, err := deviceSize(partition)
	if err != nil {
		return err
	}
	f, err := os.Open(partition)
	if err != nil {
		return err
	}
	superblock := make([]byte, 1024)
	_, err = f.ReadAt(superblock, 1024)
	f.Close()
	if err != nil {
		return fmt.Errorf("read the ext4 superblock: %w", err)
	}
	blocks, blockSize, err := bootdisk.Blocks(superblock)
	if err != nil {
		return err
	}
	want := partitionBytes / blockSize
	if want <= blocks {
		return nil
	}
	mount, err := os.Open(releaseMount)
	if err != nil {
		return err
	}
	defer mount.Close()
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, mount.Fd(), ext4ResizeFS, uintptr(unsafe.Pointer(&want)))
	if errno != 0 {
		return fmt.Errorf("resize from %d to %d blocks: %w", blocks, want, errno)
	}
	log.Printf("GoHost storage: grew the boot disk's filesystem from %s to %s", mib(blocks*blockSize), mib(want*blockSize))
	return nil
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
