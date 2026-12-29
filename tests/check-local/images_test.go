package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReuseImage(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LINUX_VERSION", "7.4")
	t.Setenv("NODE_LIST", "unused")
	const disk = "images/gohost-linux-7.4.img"
	write := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"output/initramfs-node.cpio.gz", "output/initramfs.cpio.gz", "output/bzImage", "output/check-volume.img", "gohost/bin/gohost", "images/gohost-linux-7.4-keys.img"} {
		write(name)
	}
	check := func(newest time.Time, want string) {
		t.Helper()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "output"), 0700); err != nil {
			t.Fatal(err)
		}
		got, err := reuseImage(dir, newest)
		if err != nil || got != want {
			t.Fatalf("reuseImage = %q, %v, want %q", got, err, want)
		}
	}
	check(time.Time{}, "")
	write(disk)
	path, err := filepath.Abs(disk)
	if err != nil {
		t.Fatal(err)
	}
	check(time.Time{}, path)
	future := time.Now().Add(time.Hour)
	check(future, "")
	if err := os.Chtimes("output/initramfs-node.cpio.gz", future, future); err != nil {
		t.Fatal(err)
	}
	check(time.Time{}, "")
}

func TestBuiltImageRejectsPrivateDisk(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "images"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "images", "gohost-linux-7.4-keys.img"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := builtImage(dir); err == nil {
		t.Fatal("accepted a private disk")
	}
}
