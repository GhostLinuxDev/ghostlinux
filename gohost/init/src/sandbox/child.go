//go:build linux

// Package sandbox starts and confines GoHost child processes.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

const (
	appArg      = "--release-app"
	serviceArg  = "--release-service"
	proxyArg    = "--release-proxy"
	proxyBinary = "/proxy"
)

// command re-executes init in a fresh mount namespace with an empty environment.
func command(args ...string) *exec.Cmd {
	cmd := exec.Command("/init", args...)
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	return cmd
}

func App(id, config, volume string, helpers []string) *exec.Cmd {
	return command(append([]string{appArg, id, config, volume}, helpers...)...)
}

func Service(name, id string, uid int, volume string) *exec.Cmd {
	return command(serviceArg, name, id, strconv.Itoa(uid), volume)
}

func Manager() *exec.Cmd { return command("--manager") }
func Proxy() *exec.Cmd   { return command(proxyArg) }

// ExecChild replaces a child init with its confined process. It returns
// nil only for normal boot.
func ExecChild(args []string) error {
	switch {
	case len(args) >= 2 && args[1] == appArg:
		if len(args) < 5 {
			return errors.New("--release-app requires release, config and volume arguments")
		}
		return execVolumeApp(args[2], args[3], args[4], args[5:])
	case len(args) == 6 && args[1] == serviceArg:
		return execServiceRelease(args[2], args[3], args[4], args[5])
	case len(args) == 2 && args[1] == "--manager":
		if err := enterWorkerRoot(false); err != nil {
			return err
		}
		return execConfined("/manager", uids.Manager, false)
	case len(args) == 2 && args[1] == proxyArg:
		if err := enterWorkerRoot(true); err != nil {
			return fmt.Errorf("GoHost proxy: confine the proxy: %w", err)
		}
		err := execConfined(proxyBinary, uids.Proxy, false)
		return fmt.Errorf("GoHost proxy: confine the proxy: %w", err)
	}
	return nil
}

// execServiceRelease runs in the child that a service's supervisor starts,
// as root in a new mount namespace, and becomes the service as the user its
// supervisor chose. A user that is not one for a service stops it here.
func execServiceRelease(name, id, user, volume string) error {
	if !apprelease.ValidName(name) || !apprelease.ValidName(id) {
		return fmt.Errorf("invalid service or release ID")
	}
	uid, err := uids.Parse(user)
	if err != nil {
		return fmt.Errorf("start service %s: %w", name, err)
	}
	data, err := bootdisk.VolumePath(volume)
	if err != nil {
		return fmt.Errorf("start service %s: %w", name, err)
	}
	return execRelease(filepath.Join(bootdisk.Services, name, "releases", id), "", uid, nil, data)
}

// execVolumeApp runs in the child that starts an app's release. volume is
// the attached volume it names, which GoHost has mounted, or "". helpers are
// the helper releases its supervisor chose for it, each as name:release.
func execVolumeApp(id, config, volume string, helpers []string) error {
	if !apprelease.ValidName(id) {
		return fmt.Errorf("invalid release ID")
	}
	data, err := bootdisk.VolumePath(volume)
	if err != nil {
		return err
	}
	if len(helpers) > apprelease.MaxHelpers {
		return fmt.Errorf("too many helpers")
	}
	mounts := map[string]string{}
	for _, helper := range helpers {
		name, release, found := strings.Cut(helper, ":")
		if !found || !apprelease.ValidName(name) || !apprelease.ValidName(release) || mounts[name] != "" {
			return fmt.Errorf("invalid helper %q", helper)
		}
		mounts[name] = filepath.Join(bootdisk.Services, name, "releases", release, "app")
	}
	return execRelease(filepath.Join(bootdisk.Root, "releases", id), config, uids.App, mounts, data)
}

// execRelease runs as root in a new mount namespace and becomes the release
// in src, as the user and group uid, in a root of its own with the release
// read-only at /app and the config folder config, when that is not empty, at
// /run/config, each of helpers, by name, at /helpers/<name>, and the volume
// mounted at data, when that is not empty, writable at /data. It returns
// an error, and the release does not start, unless uid is the app's
// user or one for a service, and the process has become that user and no
// other, in a root that holds nothing it should not.
func execRelease(src, config string, uid int, helpers map[string]string, data string) error {
	service := uid != uids.App
	if service {
		err := uids.CheckService(uid)
		if err != nil {
			return err
		}
		if len(helpers) != 0 {
			return errors.New("a service runs no helpers")
		}
	}
	if config != "" {
		err := checkConfigDir(config)
		if err != nil {
			return err
		}
	}
	err := enterReleaseRoot(src, config, service, helpers, data)
	if err != nil {
		return err
	}
	return execConfined("/app/app", uid, service)
}

// becomeUser gives up root for the user and group uid, with no other group.
// It returns an error unless the process is then that user and no other.
func becomeUser(uid int) error {
	err := syscall.Setgroups(nil)
	if err != nil {
		return err
	}
	err = syscall.Setgid(uid)
	if err != nil {
		return err
	}
	err = syscall.Setuid(uid)
	if err != nil {
		return err
	}
	// Nothing after this may run as root, or as any user but the one asked for.
	if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != uid || syscall.Getegid() != uid {
		return fmt.Errorf("could not become user %d: running as user %d, group %d", uid, syscall.Geteuid(), syscall.Getegid())
	}
	return nil
}

// execConfined replaces this process with the binary at path, which can
// never gain privileges.
func execConfined(path string, uid int, service bool) error {
	if err := becomeUser(uid); err != nil {
		return err
	}
	if err := checkReleaseRoot(service); err != nil {
		return err
	}
	// The binary can never gain privileges, for example through a setuid
	// file. The setting belongs to the thread that asks for it, so this
	// goroutine stays on one thread until that thread becomes the binary.
	runtime.LockOSThread()
	const prSetNoNewPrivs = 38
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	return syscall.Exec(path, []string{path}, os.Environ())
}
