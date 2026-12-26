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
	// BootFile contains GoHost, the CA bundle and deploy public keys.
	BootFile = "boot/initramfs.cpio.gz"
	// KernelFile is the kernel GRUB loads, beside the initramfs.
	KernelFile = "boot/bzImage"
	// GrubDir holds GRUB's grub.cfg, its modules and its environment block.
	GrubDir = "boot/grub"
	// GRUB clears try in GrubEnvFile before a trial boot to allow fallback.
	GrubEnvFile = GrubDir + "/grubenv"
	// UpgradePrefix marks a boot file that is still being written.
	UpgradePrefix = ".upgrade-"
	// GRUB tries KernelTry and BootTry together for one boot.
	KernelTry = "boot/bzImage.try"
	BootTry   = "boot/initramfs.try.cpio.gz"
)

// IsSystemPair checks for x86 bzImage and gzip initramfs headers.
func IsSystemPair(kernel, initramfs []byte) bool {
	return len(kernel) > 0x206 && kernel[0x1fe] == 0x55 && kernel[0x1ff] == 0xaa && string(kernel[0x202:0x206]) == "HdrS" &&
		bytes.HasPrefix(initramfs, []byte{0x1f, 0x8b})
}

// Booted hashes the current or trial pair. Call before the deploy API can replace
// the files.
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

// GrubEnv builds a 1024-byte environment block with optional try=release.
func GrubEnv(try bool) []byte {
	block := []byte("# GRUB Environment Block\n")
	if try {
		block = append(block, "try="+intent.ComponentRelease+"\n"...)
	}
	return append(block, bytes.Repeat([]byte("#"), 1024-len(block))...)
}

// ConfirmTry promotes a trial pair. Until then the next boot falls back.
func (s Store) ConfirmTry() error {
	for _, file := range [][2]string{{KernelTry, KernelFile}, {BootTry, BootFile}} {
		err := os.Rename(filepath.Join(s.Root, file[0]), filepath.Join(s.Root, file[1]))
		if err != nil {
			return err
		}
	}
	return storage.SyncDir(filepath.Join(s.Root, filepath.Dir(BootFile)))
}

// InstallBootLoader updates changed modules and initializes missing GRUB state for
// fallback. Install grub.cfg last because it loads the modules.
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

// Replace the boot file atomically so GRUB always sees a complete file.
func (s Store) replaceBootFile(name string, data []byte) error {
	return storage.WriteFile(filepath.Join(s.Root, name), UpgradePrefix+"*", data)
}

// Cleanup removes interrupted uploads before the API starts accepting new ones.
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
