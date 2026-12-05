package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// grubConfig is the grub.cfg the image under test carries.
const grubConfig = "src/build/grub.cfg"

// oldGrubConfig is grub.cfg as nodes had it before GoHost could try a new
// file once: it boots the current files, and a panic halts the node.
const oldGrubConfig = `serial --unit=0 --speed=115200
terminal_output console serial
set default=0
set timeout=0

menuentry 'GoHost' {
    echo 'Loading GoHost Linux kernel'
    linux /boot/bzImage console=tty0 console=ttyS0,115200 panic=0 ip=:::::eth0:dhcp scsi_mod.scan=sync
    echo 'Loading GoHost initramfs'
    initrd /boot/initramfs.cpio.gz
    echo 'Starting GoHost Linux'
}
`

// useOldBootLoader puts the old grub.cfg in place of the new one in a
// stopped disk image, so that the node starts as a node made before it, and
// GoHost must install the new one. The old one is padded to the new one's
// length, so that rewriting the file's contents in place leaves the
// filesystem consistent.
func useOldBootLoader(image string) error {
	current, err := os.ReadFile(grubConfig)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(image)
	if err != nil {
		return err
	}
	if bytes.Count(data, current) != 1 {
		return fmt.Errorf("could not find %s in the image", grubConfig)
	}
	padding := len(current) - len(oldGrubConfig)
	if padding < 1 {
		return fmt.Errorf("the old grub.cfg is no shorter than %s", grubConfig)
	}
	old := oldGrubConfig + strings.Repeat("#", padding-1) + "\n"
	return os.WriteFile(image, bytes.Replace(data, current, []byte(old), 1), 0600)
}

// expectNewBootLoader checks from the console of a node that started with
// the old grub.cfg that GoHost installed the new one and that the node has
// since booted through it, whose kernel command line restarts on a panic.
func expectNewBootLoader(console string) error {
	data, err := os.ReadFile(console)
	if err != nil {
		return err
	}
	installed := bytes.Index(data, []byte("installed boot/grub/grub.cfg"))
	if installed < 0 {
		return fmt.Errorf("GoHost did not install grub.cfg; see %s", filepath.Base(console))
	}
	if !bytes.Contains(data[installed:], []byte("panic=5")) {
		return fmt.Errorf("the node did not boot through the new grub.cfg; see %s", filepath.Base(console))
	}
	return nil
}
