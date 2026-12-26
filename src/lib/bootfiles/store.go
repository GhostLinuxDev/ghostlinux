// Package bootfiles owns the fixed GRUB and boot image paths.
package bootfiles

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

type Store struct{ Root string }

const (
	// BootFile is the initramfs GRUB loads, on the boot disk beside the
	// releases. It holds GoHost, the CA bundle and the deploy public keys.
	BootFile = "boot/initramfs.cpio.gz"
	// KernelFile is the kernel GRUB loads, beside the initramfs.
	KernelFile = "boot/bzImage"
	// GrubDir holds GRUB's grub.cfg, its modules and its environment block.
	GrubDir = "boot/grub"
	// GrubEnvFile is GRUB's environment block. GoHost sets try in it to boot
	// a new file once, and GRUB clears it before booting that file.
	GrubEnvFile = GrubDir + "/grubenv"
	// UpgradePrefix marks a boot file that is still being written.
	UpgradePrefix = ".upgrade-"
	// KernelTry and BootTry are the new kernel and initramfs that GRUB
	// boots once, together, in place of KernelFile and BootFile.
	KernelTry = "boot/bzImage.try"
	BootTry   = "boot/initramfs.try.cpio.gz"
)

// IsSystemPair reports whether kernel is an x86 bzImage, starting with the
// boot sector and the setup header that GRUB's linux command reads, and
// initramfs is compressed with gzip, as every initramfs the build makes is.
func IsSystemPair(kernel, initramfs []byte) bool {
	return len(kernel) > 0x206 && kernel[0x1fe] == 0x55 && kernel[0x1ff] == 0xaa && string(kernel[0x202:0x206]) == "HdrS" &&
		bytes.HasPrefix(initramfs, []byte{0x1f, 0x8b})
}

// Booted returns the SHA-256 of the kernel and the initramfs on the disk at
// root that the node started from: the new ones when tried, as the kernel
// command line says. Read them at boot, before the deploy API can replace
// them.
func Booted(root string, tried bool) (kernel, initramfs string, err error) {
	kernelPath, bootPath := KernelFile, BootFile
	if tried {
		kernelPath, bootPath = KernelTry, BootTry
	}
	kernel, err = storage.HashFile(filepath.Join(root, kernelPath))
	if err != nil {
		return "", "", fmt.Errorf("the kernel: %w", err)
	}
	initramfs, err = storage.HashFile(filepath.Join(root, bootPath))
	if err != nil {
		return "", "", fmt.Errorf("the boot file: %w", err)
	}
	return kernel, initramfs, nil
}

// GrubEnv returns GRUB's environment block, with try=release set when try,
// for GRUB to boot the new kernel and initramfs once. The block is always
// 1024 bytes.
func GrubEnv(try bool) []byte {
	block := []byte("# GRUB Environment Block\n")
	if try {
		block = append(block, "try="+intent.ComponentRelease+"\n"...)
	}
	return append(block, bytes.Repeat([]byte("#"), 1024-len(block))...)
}

// ConfirmTry makes the new kernel and initramfs the node booted its current
// ones, once the node is up on them. Call it at boot when the kernel command
// line says GRUB tried them. Until then, the next boot runs the current ones.
func (s Store) ConfirmTry() error {
	for _, file := range [][2]string{{KernelTry, KernelFile}, {BootTry, BootFile}} {
		err := os.Rename(filepath.Join(s.Root, file[0]), filepath.Join(s.Root, file[1]))
		if err != nil {
			return err
		}
	}
	return storage.SyncDir(filepath.Join(s.Root, filepath.Dir(BootFile)))
}

// InstallBootLoader puts the GRUB modules and grub.cfg at source on the boot
// disk, where they differ, and an empty environment block where there is
// none, so that a node made before them can try a new file and fall back.
// grub.cfg goes last, as it loads the modules.
func (s Store) InstallBootLoader(source string) error {
	modules, err := filepath.Glob(filepath.Join(source, "i386-pc", "*.mod"))
	if err != nil {
		return err
	}
	if len(modules) == 0 {
		return fmt.Errorf("no GRUB modules in %s", source)
	}
	err = os.MkdirAll(filepath.Join(s.Root, GrubDir, "i386-pc"), 0755)
	if err != nil {
		return err
	}
	env, err := os.Stat(filepath.Join(s.Root, GrubEnvFile))
	if err != nil || env.Size() != 1024 {
		err = s.replaceBootFile(GrubEnvFile, GrubEnv(false))
		if err != nil {
			return err
		}
		log.Print("GoHost deploy: wrote GRUB's environment block")
	}
	var names []string
	for _, module := range modules {
		names = append(names, filepath.Join("i386-pc", filepath.Base(module)))
	}
	for _, name := range append(names, "grub.cfg") {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return err
		}
		disk := filepath.Join(GrubDir, name)
		current, err := os.ReadFile(filepath.Join(s.Root, disk))
		if err == nil && bytes.Equal(current, data) {
			continue
		}
		err = s.replaceBootFile(disk, data)
		if err != nil {
			return err
		}
		log.Printf("GoHost deploy: installed %s", disk)
	}
	return nil
}

// replaceBootFile puts data in place of the boot file at name, relative to
// the boot disk, in one step, so that the disk always holds a whole one.
func (s Store) replaceBootFile(name string, data []byte) error {
	return storage.WriteFile(filepath.Join(s.Root, name), UpgradePrefix+"*", data)
}

// Cleanup deletes boot files left half written by an upload
// that a restart interrupted. Call it only before uploads are accepted.
func (s Store) Cleanup() error {
	var abandoned []string
	for _, dir := range []string{filepath.Dir(BootFile), GrubDir, filepath.Join(GrubDir, "i386-pc")} {
		found, err := filepath.Glob(filepath.Join(s.Root, dir, UpgradePrefix+"*"))
		if err != nil {
			return err
		}
		abandoned = append(abandoned, found...)
	}
	var failures []error
	for _, path := range abandoned {
		log.Printf("GoHost deploy: removing abandoned system file %s", filepath.Base(path))
		failures = append(failures, os.Remove(path))
	}
	return errors.Join(failures...)
}

func (s Store) Stage(kernel, initramfs []byte) error {
	if !IsSystemPair(kernel, initramfs) {
		return errors.New("invalid boot files")
	}
	err := s.replaceBootFile(KernelTry, kernel)
	if err != nil {
		return err
	}
	err = s.replaceBootFile(BootTry, initramfs)
	if err != nil {
		return err
	}
	err = s.replaceBootFile(GrubEnvFile, GrubEnv(true))
	if err != nil {
		return err
	}
	return nil
}
