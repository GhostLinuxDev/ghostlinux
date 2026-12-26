// Package testutil builds inputs shared by ghost command and library tests.
package testutil

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

// NoError fails at the calling test line if a setup step failed.
func NoError(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Executable returns the header of an x86-64 Linux executable, with a
// loader when dynamic is true, followed by tag so that each differs.
func Executable(t *testing.T, dynamic bool, tag string) []byte {
	t.Helper()
	header := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Ehsize: 64, Phentsize: 56, Shentsize: 64,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var progs []elf.Prog64
	if dynamic {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 64 + 56, Filesz: 1, Memsz: 1})
		header.Phoff, header.Phnum = 64, 1
	}
	var out bytes.Buffer
	err := binary.Write(&out, binary.LittleEndian, header)
	NoError(t, err)
	for _, prog := range progs {
		err = binary.Write(&out, binary.LittleEndian, prog)
		NoError(t, err)
	}
	out.WriteString(tag)
	return out.Bytes()
}
