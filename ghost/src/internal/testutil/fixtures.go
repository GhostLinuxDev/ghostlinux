// Package testutil builds inputs shared by ghost command and library tests.
package testutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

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
	if err != nil {
		t.Fatal(err)
	}
	for _, prog := range progs {
		err = binary.Write(&out, binary.LittleEndian, prog)
		if err != nil {
			t.Fatal(err)
		}
	}
	out.WriteString(tag)
	return out.Bytes()
}

// DeployKey writes a fresh deploy key to a temporary credentials folder.
func DeployKey(t *testing.T, secrets string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := signing.Path(secrets)
	err = os.MkdirAll(filepath.Dir(path), 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(path, private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// GiveKeyList writes the operator's key list in secrets, as ghost root new
// would: a new root, and the deploy key in secrets with the deploy scopes.
// It returns the list's envelope, which an image would carry.
func GiveKeyList(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		t.Fatal(err)
	}
	list := keys.List{Name: keylist.Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}},
		{Key: keys.Ed25519Signer(deploy).Public(), Label: "deploy", Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	err = keylist.Write(secrets, envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}
