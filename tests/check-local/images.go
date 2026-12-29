package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
)

// Use only the keyless image and its matching build outputs. A later build
// may have replaced the boot files without updating the disk.
func reuseImage(dir string, newest time.Time) (string, error) {
	version := os.Getenv("LINUX_VERSION")
	if version == "" || strings.Trim(version, "0123456789.") != "" {
		return "", nil
	}
	image, err := filepath.Abs("images/gohost-linux-" + version + ".img")
	if err != nil {
		return "", err
	}
	disk, err := os.Lstat(image)
	if err != nil || !disk.Mode().IsRegular() || disk.Size() == 0 || newest.After(disk.ModTime()) {
		return "", nil
	}
	files := []string{"output/initramfs-node.cpio.gz", "output/initramfs.cpio.gz", "output/check-volume.img", "gohost/bin/gohost"}
	for _, name := range append(files, "output/bzImage") {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return "", nil
		}
		// make image formats the test volume after building both disks.
		if name != "output/check-volume.img" && info.ModTime().After(disk.ModTime()) {
			return "", nil
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "gohost/bin"), 0755); err != nil {
		return "", err
	}
	for _, name := range files {
		if err := fixture.CopyFile(filepath.Join(dir, name), name); err != nil {
			return "", err
		}
	}
	return image, nil
}

// A disposable build has exactly one disk because NODE_LIST is empty.
func builtImage(dir string) (string, error) {
	images, err := filepath.Glob(filepath.Join(dir, "images", "gohost-linux-*.img"))
	if err != nil || len(images) != 1 || strings.HasSuffix(images[0], "-keys.img") {
		return "", fmt.Errorf("expected one keyless image in %s/images", dir)
	}
	return images[0], nil
}

func (r *runner) seedImage(ctx context.Context, image string, overlay []byte) error {
	data, err := os.ReadFile(r.list)
	if err != nil {
		return err
	}
	archive, err := fixture.FileArchive("run/private/deploy/keys.json", 0100400, data)
	if err != nil {
		return err
	}
	out := filepath.Join(r.Dir, "output/qemu")
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "test.cpio.gz"), append(archive, overlay...), 0600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", image+":/node.img:ro", "-v", out+":/out", "-v", filepath.Join(r.Dir, "tests/qemu/images.sh")+":/images.sh:ro",
		"gohost-builder", "sh", "/images.sh", "test")
	cmd.Env = r.env
	cmd.Stdout, cmd.Stderr = r.Log, io.MultiWriter(os.Stderr, r.Log)
	return cmd.Run()
}
