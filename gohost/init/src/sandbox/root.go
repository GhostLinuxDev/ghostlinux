//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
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

// StageConfig writes a private copy, never opening a manager-supplied path.
func StageConfig(data []byte, uid int) (string, error) {
	if data == nil {
		return "", nil
	}
	if len(data) > 64<<10 {
		return "", errors.New("oversize config")
	}
	err := os.MkdirAll(configDir, 0700)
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

// ExpireConfig removes the config folder dir after configLife, or as soon as
// done is closed when the process exits sooner. The release sees the same
// folder, so the config is gone from its root too.
func ExpireConfig(dir string, done <-chan struct{}) {
	select {
	case <-time.After(configLife):
	case <-done:
	}
	err := os.RemoveAll(dir)
	if err != nil {
		log.Printf("GoHost init: remove config: %v", err)
	}
}

// checkConfigDir reports whether dir is a folder StageConfig could have made.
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
	err := newRoot("0755")
	if err != nil {
		return err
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
	err = bindRelease(src, "app", true, protect)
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
		err = bindRelease(executable, target, false, protect)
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
	err = switchRoot()
	if err != nil {
		return err
	}
	return os.Chdir("/app")
}

// bindRelease walks the manager-owned tree one component at a time. Pin
// the inode through mount, so a concurrent rename cannot substitute a link.
func bindRelease(src, target string, dir bool, flags uintptr) error {
	rel, err := filepath.Rel(bootdisk.Root, src)
	if err != nil || !filepath.IsLocal(rel) {
		return errors.New("invalid release path")
	}
	fd, err := syscall.Open(bootdisk.Root, syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { syscall.Close(fd) }()
	for _, part := range strings.Split(rel, "/") {
		next, err := syscall.Openat(fd, part, syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		syscall.Close(fd)
		fd = next
		var st syscall.Stat_t
		if err = syscall.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Uid != uids.Manager {
			return errors.New("unexpected release owner")
		}
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if dir && st.Mode&syscall.S_IFMT != syscall.S_IFDIR || !dir && st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return errors.New("invalid release file type")
	}
	return bindReadOnly("/proc/self/fd/"+strconv.Itoa(fd), target, flags)
}

// enterWorkerRoot exposes only public config and routes to the proxy.
// The manager's store keeps its old disk layout, with privileged trees
// covered by empty read-only mounts.
func enterWorkerRoot(proxy bool) error {
	if err := newRoot("0755"); err != nil {
		return err
	}
	const ro = rootFlags | syscall.MS_RDONLY
	binary := "/manager"
	type mount struct {
		source, target string
		flags          uintptr
	}
	mounts := []mount{{route.Directory, route.Directory, rootFlags}, {bootdisk.Root, "/store", rootFlags}}
	if proxy {
		binary = proxyBinary
		mounts = []mount{{route.Directory, route.Directory, ro}, {bootdisk.Root + "/gohost/tls", "/tls", rootFlags}}
	}
	if err := bindFile(binary, syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV); err != nil {
		return err
	}
	if err := os.MkdirAll(releaseRoot+"/etc/ssl/certs", 0755); err != nil {
		return err
	}
	for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/resolv.conf"} {
		if err := bindFile(path, ro); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, m := range mounts {
		if err := os.MkdirAll(filepath.Join(releaseRoot, m.target), 0755); err != nil {
			return err
		}
		if err := bindReadOnly(m.source, m.target, m.flags); err != nil {
			return fmt.Errorf("mount %s: %w", m.target, err)
		}
	}
	if !proxy {
		for _, name := range []string{"boot", "gohost", "lost+found"} {
			target := filepath.Join(releaseRoot, "store", name)
			if err := syscall.Mount("ramfs", target, "ramfs", ro, "mode=0555"); err != nil {
				return err
			}
		}
	}
	if err := switchRoot(); err != nil {
		return err
	}
	return os.Chdir("/")
}

const rootFlags = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC

func newRoot(mode string) error {
	err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, "")
	if err != nil {
		return fmt.Errorf("make child mount namespace private: %w", err)
	}
	err = os.MkdirAll(releaseRoot, 0700)
	if err != nil {
		return err
	}
	err = syscall.Mount("ramfs", releaseRoot, "ramfs", rootFlags, "mode="+mode)
	if err != nil {
		return fmt.Errorf("mount root: %w", err)
	}
	return nil
}

// switchRoot makes releaseRoot /. GoHost runs from the initramfs, whose root
// pivot_root cannot replace, so the new root is moved over / and entered
// with chroot, as switch_root does. A process that then gives up root
// cannot leave it: it keeps no capabilities.
func switchRoot() error {
	err := syscall.Mount("", releaseRoot, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|rootFlags, "")
	if err != nil {
		return fmt.Errorf("protect root: %w", err)
	}
	err = os.Chdir(releaseRoot)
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
