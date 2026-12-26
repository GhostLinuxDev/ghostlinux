//go:build linux

package app

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

// A release runs in a root of its own, which holds only what it needs: its
// release, its config for a moment after it starts, the CA certificates, the
// DNS resolvers and /dev/null. A background service also gets /proc and an
// empty /sys, and an app the helpers its release lists. Nothing else on the
// node, such as other releases or GoHost's own files, is there to be reached.

const (
	dataDir = "data"
	// configDir holds GoHost's copy of each process's config, in a folder of
	// its own for each start. Only root can reach it.
	configDir = "/run/private/config"
	// configLife is how long a process has to read its config after it
	// starts. Then its copy is removed.
	configLife = 10 * time.Second
	// appConfigDir is where a release finds its config, read-only.
	appConfigDir = "/run/config"
	// releaseRoot is where a release's root is built, in its own mount
	// namespace, before it becomes /.
	releaseRoot = "/run/root"
)

// stageConfig copies the config file at source into a new folder under
// configDir, which the user uid owns and may only read, and returns that
// folder. The release sees the folder at appConfigDir.
func stageConfig(source string, uid int) (string, error) {
	data, err := os.ReadFile(source)
	if err != nil {
		return "", err
	}
	err = os.MkdirAll(configDir, 0700)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(configDir, "")
	if err != nil {
		return "", err
	}
	file := filepath.Join(dir, "env")
	err = os.WriteFile(file, data, 0400)
	if err == nil {
		err = os.Chown(file, uid, uid)
	}
	if err == nil {
		err = os.Chown(dir, uid, uid)
	}
	if err == nil {
		err = os.Chmod(dir, 0500)
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// expireConfig removes the config folder dir after configLife, or as soon as
// done is closed when the process exits sooner. The release sees the same
// folder, so the config is gone from its root too.
func expireConfig(dir string, done <-chan struct{}) {
	timer := time.NewTimer(configLife)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-done:
	}
	err := os.RemoveAll(dir)
	if err != nil {
		log.Printf("GoHost init: remove config: %v", err)
	}
}

// checkConfigDir reports whether dir is a folder stageConfig could have made.
func checkConfigDir(dir string) error {
	if filepath.Dir(dir) != configDir || !apprelease.ValidName(filepath.Base(dir)) {
		return fmt.Errorf("invalid config folder %q", dir)
	}
	return nil
}

// enterReleaseRoot builds the release's root and makes it /. The release in
// src is at /app, and the config folder, if config is not empty, at
// appConfigDir. A service also gets /proc and an empty /sys. Each of
// helpers, a helper's executable by its name, is at /helpers/<name>: a
// helper keeps its name there because some tools, such as git, find
// themselves by it. The caller is root, in a mount namespace of its own
// whose mounts are private.
//
// The release cannot leave it: it keeps no capabilities.
func enterReleaseRoot(src, config string, service bool, helpers map[string]string, data string) error {
	err := os.MkdirAll(releaseRoot, 0700)
	if err != nil {
		return err
	}
	err = syscall.Mount("ramfs", releaseRoot, "ramfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "mode=0755")
	if err != nil {
		return fmt.Errorf("mount root: %w", err)
	}
	dirs := []string{"app", "dev", "etc/ssl/certs"}
	if config != "" {
		dirs = append(dirs, "run/config")
	}
	if service {
		dirs = append(dirs, "proc", "sys")
	}
	if len(helpers) != 0 {
		dirs = append(dirs, "helpers")
	}
	if data != "" {
		dirs = append(dirs, dataDir)
	}
	for _, dir := range dirs {
		err = os.MkdirAll(filepath.Join(releaseRoot, dir), 0755)
		if err != nil {
			return err
		}
	}

	const protect = syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV
	err = bindReadOnly(src, "app", protect)
	if err != nil {
		return fmt.Errorf("mount release: %w", err)
	}
	// Like /app, a helper is mounted without MS_NOEXEC, so that the release
	// can run it.
	for name, executable := range helpers {
		target := filepath.Join("helpers", name)
		err = os.WriteFile(filepath.Join(releaseRoot, target), nil, 0555)
		if err != nil {
			return fmt.Errorf("mount helper %s: %w", name, err)
		}
		err = bindReadOnly(executable, target, protect)
		if err != nil {
			return fmt.Errorf("mount helper %s: %w", name, err)
		}
	}
	if data != "" {
		// The one place a release can write: its volume, which holds data
		// and runs nothing.
		err = bindReadOnly(data, dataDir, bootdisk.VolumeFlags)
		if err != nil {
			return fmt.Errorf("mount volume: %w", err)
		}
	}
	if config != "" {
		err = bindReadOnly(config, "run/config", protect|syscall.MS_NOEXEC)
		if err != nil {
			return fmt.Errorf("mount config: %w", err)
		}
		os.Setenv("GOHOST_CONFIG_FILE", filepath.Join(appConfigDir, "env"))
	}
	files := []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/resolv.conf"}
	for _, file := range files {
		err = bindFile(file, protect|syscall.MS_NOEXEC)
		if errors.Is(err, fs.ErrNotExist) {
			// A node whose DHCP named no resolver has no resolv.conf.
			continue
		}
		if err != nil {
			return fmt.Errorf("mount %s: %w", file, err)
		}
	}
	// A device file needs a mount without nodev.
	err = bindFile("/dev/null", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NOEXEC)
	if err != nil {
		return fmt.Errorf("mount /dev/null: %w", err)
	}
	if service {
		err = syscall.Mount("proc", filepath.Join(releaseRoot, "proc"), "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
		if err != nil {
			return fmt.Errorf("mount /proc: %w", err)
		}
	}
	// Nothing more is added, so the root itself becomes read-only.
	err = syscall.Mount("", releaseRoot, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("protect root: %w", err)
	}

	err = switchRoot()
	if err != nil {
		return err
	}
	return os.Chdir("/app")
}

// enterProxyRoot makes a read-only root that holds only the proxy, and
// enters it. The caller is root, in a mount namespace of its own whose
// mounts are private.
func enterProxyRoot() error {
	err := os.MkdirAll(releaseRoot, 0700)
	if err != nil {
		return err
	}
	const protect = syscall.MS_NOSUID | syscall.MS_NODEV
	err = syscall.Mount("ramfs", releaseRoot, "ramfs", protect|syscall.MS_NOEXEC, "mode=0555")
	if err != nil {
		return fmt.Errorf("mount root: %w", err)
	}
	// The root does not let it run, so the binary is mounted without
	// MS_NOEXEC.
	err = bindFile(proxyBinary, syscall.MS_RDONLY|protect)
	if err != nil {
		return fmt.Errorf("mount the proxy: %w", err)
	}
	err = syscall.Mount("", releaseRoot, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|protect|syscall.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("protect root: %w", err)
	}
	err = switchRoot()
	if err != nil {
		return err
	}
	return os.Chdir("/")
}

// switchRoot makes releaseRoot /. GoHost runs from the initramfs, whose root
// pivot_root cannot replace, so the new root is moved over / and entered
// with chroot, as switch_root does. A process that then gives up root
// cannot leave it: it keeps no capabilities.
func switchRoot() error {
	err := os.Chdir(releaseRoot)
	if err != nil {
		return err
	}
	err = syscall.Mount(releaseRoot, "/", "", syscall.MS_MOVE, "")
	if err != nil {
		return fmt.Errorf("move root: %w", err)
	}
	err = syscall.Chroot(".")
	if err != nil {
		return fmt.Errorf("enter root: %w", err)
	}
	return nil
}

// bindReadOnly mounts source at target, a path in releaseRoot, with flags,
// which include MS_RDONLY for everything but a release's volume.
func bindReadOnly(source, target string, flags uintptr) error {
	target = filepath.Join(releaseRoot, target)
	err := syscall.Mount(source, target, "", syscall.MS_BIND, "")
	if err != nil {
		return err
	}
	return syscall.Mount("", target, "", syscall.MS_BIND|syscall.MS_REMOUNT|flags, "")
}

// bindFile mounts the file at path, read-only, at the same path in
// releaseRoot.
func bindFile(path string, flags uintptr) error {
	_, err := os.Stat(path)
	if err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(releaseRoot, path), nil, 0444)
	if err != nil {
		return err
	}
	return bindReadOnly(path, path, flags)
}

// checkReleaseRoot runs as the release's user, just before the release
// starts, and returns an error if the root holds what a release must not
// reach. A service needs /proc, and an app must not have it.
func checkReleaseRoot(service bool) error {
	absent := []string{"/run/private", "/init", "/run/root"}
	if !service {
		absent = append(absent, "/proc")
	}
	for _, path := range absent {
		_, err := os.Lstat(path)
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the release's root has %s (%v)", path, err)
		}
	}
	return nil
}
