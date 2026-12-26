package systemrelease

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// Local reads the kernel and initramfs make image built, or the files
// the caller names in place of either, and signs a manifest for them with the
// deploy key, as a local build named for the two files.
func Local(dir, secrets, kernelPath, initramfsPath string) (Pair, error) {
	kernel, err := readUpgradeFile(dir, Kernel, kernelPath, "kernel", "kernel")
	if err != nil {
		return Pair{}, err
	}
	initramfs, err := readUpgradeFile(dir, Initramfs, initramfsPath, "boot file", "initramfs")
	if err != nil {
		return Pair{}, err
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		return Pair{}, exit.Failed(err)
	}
	build := "local-" + release.HashFile([]byte(kernel.Hash + initramfs.Hash))[:12]
	oldest := GhostVersion()
	if oldest == "" {
		oldest = "v0.0.0"
	}
	manifest, err := release.SignManifest(release.Manifest{Build: build, Ghost: oldest, Files: []release.File{
		{Name: Kernel, SHA256: kernel.Hash, Size: int64(len(kernel.Data))},
		{Name: Initramfs, SHA256: initramfs.Hash, Size: int64(len(initramfs.Data))},
	}}, keys.Ed25519Signer(deploy))
	if err != nil {
		return Pair{}, err
	}
	return Pair{Name: "build " + build, Manifest: manifest, Kernel: kernel, Initramfs: initramfs}, nil
}

// readUpgradeFile reads the file at path, or the one make image built at
// built when path is "". what names it for a person to read.
func readUpgradeFile(dir, built, path, what, flag string) (File, error) {
	if path == "" {
		var err error
		path, err = BuiltFile(dir, filepath.Join("output", built))
		if err != nil {
			return File{}, exit.Usage(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, exit.Usage(fmt.Errorf("read the %s (run make image first, or name one with --%s): %w", what, flag, err))
	}
	return File{Path: path, Data: data, Hash: release.HashFile(data)}, nil
}
