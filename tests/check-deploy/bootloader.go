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

// Simulate GRUB before trial boots and automatic restart on panic.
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

// Pad the legacy grub.cfg to replace it in place on a stopped image without
// changing filesystem metadata.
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

// The panic restart flag on the console proves the upgraded GRUB config booted.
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
