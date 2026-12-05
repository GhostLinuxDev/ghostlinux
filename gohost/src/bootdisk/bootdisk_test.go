package bootdisk

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// imageSectors is the size of the image's partition: 63 MiB.
const imageSectors = 63 * 2048

// imageMBR returns sector 0 as the image's build writes it, with a boot code
// byte that must survive.
func imageMBR() []byte {
	sector0 := make([]byte, SectorSize)
	sector0[0] = 0xeb
	sector0[440] = 0x53
	entry := sector0[entries : entries+entrySize]
	entry[0], entry[4] = 0x80, linuxPartition
	binary.LittleEndian.PutUint32(entry[8:12], PartitionStart)
	binary.LittleEndian.PutUint32(entry[12:16], imageSectors)
	sector0[510], sector0[511] = 0x55, 0xaa
	return sector0
}

func TestGrow(t *testing.T) {
	tenGB := uint64(10 << 30 / SectorSize)
	grown, sectors, changed, err := Grow(imageMBR(), imageSectors, tenGB)
	if err != nil || !changed {
		t.Fatalf("grow on a 10 GB disk: %v, changed %v", err, changed)
	}
	if want := uint64(Target/SectorSize - PartitionStart); sectors != want {
		t.Fatalf("grew to %d sectors, want %d", sectors, want)
	}
	if got := binary.LittleEndian.Uint32(grown[entries+12 : entries+16]); uint64(got) != sectors {
		t.Fatalf("the MBR gives %d sectors, want %d", got, sectors)
	}
	// Only the first entry's size and end address change.
	before := imageMBR()
	for i := range grown {
		if grown[i] != before[i] && (i < entries+5 || i >= entries+16 || (i >= entries+8 && i < entries+12)) {
			t.Fatalf("byte %d changed from %#x to %#x", i, before[i], grown[i])
		}
	}

	// Grown once, it does not grow again.
	again, size, changed, err := Grow(grown, sectors, tenGB)
	if err != nil || changed || size != sectors || !bytes.Equal(again, grown) {
		t.Fatalf("grow a grown disk: %v, changed %v, %d sectors", err, changed, size)
	}

	// A disk smaller than Target grows to its end.
	small := uint64(256 << 20 / SectorSize)
	_, sectors, changed, err = Grow(imageMBR(), imageSectors, small)
	if err != nil || !changed || sectors != small-PartitionStart {
		t.Fatalf("grow on a 256 MiB disk: %v, changed %v, %d sectors", err, changed, sectors)
	}
	// The image's own 64 MiB disk has no room to grow.
	_, _, changed, err = Grow(imageMBR(), imageSectors, 64<<20/SectorSize)
	if err != nil || changed {
		t.Fatalf("grow on the image's disk: %v, changed %v", err, changed)
	}
}

func TestGrowRefuses(t *testing.T) {
	tenGB := uint64(10 << 30 / SectorSize)
	for name, test := range map[string]struct {
		change    func([]byte)
		partition uint64
	}{
		"no MBR":                   {func(s []byte) { s[510] = 0 }, imageSectors},
		"another partition type":   {func(s []byte) { s[entries+4] = 0x07 }, imageSectors},
		"another start":            {func(s []byte) { binary.LittleEndian.PutUint32(s[entries+8:], 63) }, imageSectors},
		"a second partition":       {func(s []byte) { s[entries+entrySize+4] = linuxPartition }, imageSectors},
		"a size the kernel denies": {func([]byte) {}, imageSectors - 1},
	} {
		sector0 := imageMBR()
		test.change(sector0)
		_, _, changed, err := Grow(sector0, test.partition, tenGB)
		if err == nil || changed {
			t.Errorf("%s: grew, %v", name, err)
		}
	}
	_, _, _, err := Grow(make([]byte, 100), imageSectors, tenGB)
	if err == nil {
		t.Error("grew a short sector")
	}
}

func TestBlocks(t *testing.T) {
	superblock := make([]byte, 1024)
	_, _, err := Blocks(superblock)
	if err == nil {
		t.Fatal("read a superblock with no magic")
	}
	superblock[56], superblock[57] = 0x53, 0xef
	binary.LittleEndian.PutUint32(superblock[4:8], 64512)
	count, size, err := Blocks(superblock)
	if err != nil || count != 64512 || size != 1024 {
		t.Fatalf("1 KiB blocks: %d of %d, %v", count, size, err)
	}
	binary.LittleEndian.PutUint32(superblock[24:28], 2)
	binary.LittleEndian.PutUint32(superblock[0x60:0x64], 0x80)
	binary.LittleEndian.PutUint32(superblock[0x150:0x154], 1)
	count, size, err = Blocks(superblock)
	if err != nil || count != 1<<32|64512 || size != 4096 {
		t.Fatalf("64bit, 4 KiB blocks: %d of %d, %v", count, size, err)
	}
	_, _, err = Blocks(superblock[:100])
	if err == nil {
		t.Fatal("read a short superblock")
	}
}

func TestParentDisk(t *testing.T) {
	for name, want := range map[string]string{
		"vda1":      "vda",
		"sda1":      "sda",
		"nvme0n1p1": "nvme0n1",
		"vda2":      "",
		"vda11":     "",
		"vda":       "",
		"1":         "",
		"nvme0n1p2": "",
	} {
		got, err := ParentDisk(name)
		if want == "" {
			if err == nil {
				t.Errorf("ParentDisk(%q) = %q, want an error", name, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("ParentDisk(%q) = %q, %v, want %q", name, got, err, want)
		}
	}
}
