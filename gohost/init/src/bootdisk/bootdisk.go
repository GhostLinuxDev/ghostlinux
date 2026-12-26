// Package bootdisk computes how to grow the image's GOHOST partition and ext4
// filesystem at boot. GoHost handles disk and kernel I/O.
package bootdisk

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// SectorSize is the size of a sector, as the MBR counts them.
	SectorSize = 512
	// Target caps the partition end relative to disk start.
	Target = 2 << 30
	// PartitionStart leaves room for GRUB's core image.
	PartitionStart = 2048
	// linuxPartition is the MBR partition type of the image's partition.
	linuxPartition = 0x83
	// entries is where the four MBR partition entries start in sector 0.
	entries = 446
	// entrySize is the size of one MBR partition entry.
	entrySize = 16
)

// Grow updates sector 0 and returns the new partition size in sectors, capped by
// Target and disk size. It rejects unfamiliar layouts and leaves sufficiently
// large partitions unchanged. Pass the kernel's current sector counts.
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
	// Saturate CHS to signal that the LBA fields apply.
	entry[5], entry[6], entry[7] = 0xfe, 0xff, 0xff
	return grown, sectors, true, nil
}

// Blocks reads count and size from the 1 KiB ext4 superblock at offset 1024.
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

// ParentDisk accepts only first partitions, e.g. vda1 or nvme0n1p1.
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
