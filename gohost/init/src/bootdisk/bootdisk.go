// Package bootdisk works out how far to grow a node's boot disk. The image
// is a small disk, so that it is quick to copy, with one ext4 partition,
// GOHOST. A node's own disk is larger, and at boot GoHost grows the partition
// and its filesystem into it, up to Target, so that the releases and boot
// files have room. This package only reads and changes bytes: GoHost does
// the reading, writing and asking the kernel.
package bootdisk

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// SectorSize is the size of a sector, as the MBR counts them.
	SectorSize = 512
	// Target is how large the partition and its filesystem grow to, from the
	// start of the disk, where the disk is large enough.
	Target = 2 << 30
	// PartitionStart is the sector the image's GOHOST partition starts at,
	// after GRUB's core image.
	PartitionStart = 2048
	// linuxPartition is the MBR partition type of the image's partition.
	linuxPartition = 0x83
	// entries is where the four MBR partition entries start in sector 0.
	entries = 446
	// entrySize is the size of one MBR partition entry.
	entrySize = 16
)

// Grow returns sector 0 of a disk with its first partition grown to end at
// Target, or at the end of the disk if that comes first, and the partition's
// new size in sectors. It returns changed false, and sector 0 as it was, if
// the partition is already that large. partitionSectors is the size the
// kernel gives the partition and diskSectors the size of the whole disk.
// It refuses a disk that is not laid out as the image lays it out, so that it
// never changes a partition table it did not write.
func Grow(sector0 []byte, partitionSectors, diskSectors uint64) (grown []byte, sectors uint64, changed bool, err error) {
	if len(sector0) != SectorSize {
		return nil, 0, false, fmt.Errorf("sector 0 is %d bytes, not %d", len(sector0), SectorSize)
	}
	if sector0[510] != 0x55 || sector0[511] != 0xaa {
		return nil, 0, false, errors.New("the disk has no MBR")
	}
	first := sector0[entries : entries+entrySize]
	if first[4] != linuxPartition {
		return nil, 0, false, fmt.Errorf("the first partition has type %#x, not %#x", first[4], linuxPartition)
	}
	start := uint64(binary.LittleEndian.Uint32(first[8:12]))
	size := uint64(binary.LittleEndian.Uint32(first[12:16]))
	if start != PartitionStart {
		return nil, 0, false, fmt.Errorf("the first partition starts at sector %d, not %d", start, PartitionStart)
	}
	if size != partitionSectors {
		return nil, 0, false, fmt.Errorf("the MBR gives the first partition %d sectors, but the kernel gives it %d", size, partitionSectors)
	}
	for i := 1; i < 4; i++ {
		entry := sector0[entries+i*entrySize : entries+(i+1)*entrySize]
		for _, b := range entry {
			if b != 0 {
				return nil, 0, false, fmt.Errorf("the disk has more than one partition")
			}
		}
	}
	end := min(uint64(Target/SectorSize), diskSectors)
	if end <= start+size {
		return sector0, size, false, nil
	}
	sectors = end - start
	grown = append([]byte(nil), sector0...)
	entry := grown[entries : entries+entrySize]
	binary.LittleEndian.PutUint32(entry[12:16], uint32(sectors))
	// The CHS address of the last sector is past what CHS can give, so it
	// takes the value that says to use the LBA fields.
	entry[5], entry[6], entry[7] = 0xfe, 0xff, 0xff
	return grown, sectors, true, nil
}

// Blocks returns the block count and block size an ext4 superblock gives,
// from the 1024 bytes at offset 1024 of the filesystem.
func Blocks(superblock []byte) (count, size uint64, err error) {
	if len(superblock) < 1024 {
		return 0, 0, errors.New("short ext4 superblock")
	}
	if superblock[56] != 0x53 || superblock[57] != 0xef {
		return 0, 0, errors.New("not an ext4 superblock")
	}
	logSize := binary.LittleEndian.Uint32(superblock[24:28])
	if logSize > 6 {
		return 0, 0, fmt.Errorf("unexpected ext4 block size 1024 << %d", logSize)
	}
	count = uint64(binary.LittleEndian.Uint32(superblock[4:8]))
	// A filesystem with the 64bit feature keeps the high half of the count.
	if binary.LittleEndian.Uint32(superblock[0x60:0x64])&0x80 != 0 {
		count |= uint64(binary.LittleEndian.Uint32(superblock[0x150:0x154])) << 32
	}
	return count, 1024 << logSize, nil
}

// ParentDisk returns the name of the disk that holds the first partition
// name, such as vda for vda1 or nvme0n1 for nvme0n1p1. It refuses any other
// partition.
func ParentDisk(name string) (string, error) {
	rest, ok := cutSuffix(name, "1")
	// A digit before the 1 would make this partition 11 or more.
	if !ok || rest == "" || isDigit(rest[len(rest)-1]) {
		return "", fmt.Errorf("%s is not the first partition of a disk", name)
	}
	disk, ok := cutSuffix(rest, "p")
	if ok && disk != "" && isDigit(disk[len(disk)-1]) {
		return disk, nil
	}
	return rest, nil
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) < len(suffix) || s[len(s)-len(suffix):] != suffix {
		return s, false
	}
	return s[:len(s)-len(suffix)], true
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
