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

// ExecChild enters confinement on re-exec and returns nil only for normal boot.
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

// Validate the service UID before leaving root in the private mount namespace.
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

// volume is optional. The supervisor supplies helpers as name:release pairs.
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

// Start as root in a private mount namespace. Mount /app read-only, optional
// config at /run/config, named helpers under /helpers and writable storage at
// /data. Fail closed unless both the new root and workload identity pass
// validation.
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
	// If memory runs out, kill a release before the manager or proxy.
	err := os.WriteFile("/proc/self/oom_score_adj", []byte("500"), 0)
	if err != nil {
		return fmt.Errorf("set OOM score: %w", err)
	}
	err = enterReleaseRoot(src, config, service, helpers, data)
	if err != nil {
		return err
	}
	return execConfined("/app/app", uid, service)
}

// Drop root and supplementary groups, then verify the resulting UID and GID.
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

func execConfined(path string, uid int, service bool) error {
	if err := becomeUser(uid); err != nil {
		return err
	}
	if err := checkReleaseRoot(service); err != nil {
		return err
	}
	// PR_SET_NO_NEW_PRIVS applies per thread. Stay on this thread through exec
	// to prevent privilege gains from setuid binaries.
	runtime.LockOSThread()
	const prSetNoNewPrivs = 38
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	return syscall.Exec(path, []string{path}, os.Environ())
}
