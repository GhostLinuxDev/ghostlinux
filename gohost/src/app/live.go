//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/outbound"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// appName is the app this node runs, from its settings. It is empty until
// the node has them.
var appName atomic.Pointer[string]

// runNode runs a node from its boot disk: its key, its settings and its
// releases are there. The deploy API starts whatever else fails, so that
// ghost can set the node up, or recover it with a deploy or a rollback.
func runNode(ctx context.Context, stop context.CancelFunc, output io.Writer, disk string) {
	log.Print("GoHost storage: using the boot disk for app releases")
	growPartition(disk)
	err := useReleaseStore(disk)
	if err != nil {
		log.Printf("GoHost init: release setup failed: %v", err)
		<-ctx.Done()
		return
	}
	growFilesystem(disk)
	clock := newBootClock(deploy.ReadStopping(releaseMount))
	clock.times.Disk = clock.stage()
	// A node may have to look up its collector or Let's Encrypt.
	err = prepareSystem(true)
	if err != nil {
		log.Printf("GoHost init: %v", err)
	}
	loadNodeIdentity()
	keys, err := loadDeployKeys()
	if err != nil {
		log.Printf("GoHost init: no release can be verified: %v", err)
	}
	apps := live.New(ctx, func(id string, candidate bool) (*live.Process, error) {
		// Checked at every start, not only on upload, so a release whose
		// files changed on the disk does not run.
		trust := deploy.Trust{Keys: keys}
		if name := appName.Load(); name != nil {
			trust.App = *name
		}
		err := trust.Verify(releaseMount, id)
		if err != nil {
			return nil, fmt.Errorf("verify release %s: %w", id, err)
		}
		ports, err := deploy.OutboundPorts(releaseMount, candidate)
		if err != nil {
			return nil, fmt.Errorf("start release %s: %w", id, err)
		}
		return launchApp(id, deploy.ConfigPath(releaseMount, candidate), ports, output)
	})
	defer apps.Shutdown()
	services := &deploy.Services{Root: servicesDir, Keys: keys, New: func(name string) deploy.Service {
		return newService(ctx, name, keys, output)
	}}
	defer services.Shutdown()
	configure := func(node settings.Node) error {
		return applySettings(ctx, stop, output, apps, node)
	}

	// Hashing the system takes a moment, so it runs beside the app's start
	// and delays neither it nor the deploy API, which services expect to find.
	try := triedComponent()
	type system struct{ gohost, initramfs, kernel string }
	booted := make(chan system, 1)
	go func() {
		gohost, initramfs, kernel := bootedSystem(try)
		booted <- system{gohost, initramfs, kernel}
	}()

	app := ""
	node, bootErr := settings.Load(filepath.Join(releaseMount, deploy.SettingsFile))
	switch {
	case errors.Is(bootErr, settings.ErrNone):
		log.Print("GoHost init: this node has no settings. Run ghost enrol.")
	case bootErr != nil:
		// The node takes new settings as if it had none.
		log.Printf("GoHost init: the stored settings cannot be used, so run ghost enrol: %v", bootErr)
	default:
		app = node.App
		// Without a frontend the deploy API still runs.
		err = configure(node)
		if err != nil {
			log.Printf("GoHost init: %v", err)
		}
		bootErr = bootRelease(apps)
		if errors.Is(bootErr, deploy.ErrNoRelease) {
			log.Print("GoHost init: no release has been deployed. Run ghost deploy.")
		} else if bootErr != nil {
			log.Printf("GoHost init: no app is running: %v", bootErr)
		}
		services.Boot()
	}
	clock.times.App = clock.stage()
	store := &deploy.Server{Root: releaseMount, App: app, Configure: configure, Keys: keys, Activate: apps.Activate,
		Restarts: apps.Restarts, Logs: recentLogs.Lines, BootError: bootErr, Services: services}
	running := <-booted
	store.GoHost, store.Initramfs, store.Kernel = running.gohost, running.initramfs, running.kernel
	store.KernelRelease = kernelRelease()
	store.Restart = func() {
		restartRequested.Store(int64(uptime()))
		restarting.Store(true)
		stop()
	}
	clock.times.API = clock.stage()
	clock.log()
	store.Boot, store.Uptime = &clock.times, uptime
	// A node that reaches its deploy API on a new file keeps it, before the
	// API takes an upload that could replace that file. One that does not
	// runs its current files at the next boot.
	listening := func() {
		if try != "" {
			err := store.ConfirmTry(try)
			if err != nil {
				log.Printf("GoHost init: keep the new %s: %v", try, err)
			} else {
				log.Printf("GoHost init: the new %s booted, and is now the current one", try)
			}
		}
		err := store.InstallBootLoader(bootLoaderSource)
		if err != nil {
			log.Printf("GoHost init: install GRUB's files: %v", err)
		}
	}
	err = startDeployAPI(ctx, store, apps, listening)
	if err != nil {
		log.Printf("GoHost deploy: setup failed: %v", err)
	}
	<-ctx.Done()
}

// bootLoaderSource holds the grub.cfg and GRUB modules GoHost carries.
const bootLoaderSource = "/grub"

// triedComponent returns the component GRUB booted a new file for, from the
// kernel command line, or "" when it booted the current files.
func triedComponent() string {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log.Printf("GoHost init: read the kernel command line: %v", err)
		return ""
	}
	for _, field := range strings.Fields(string(cmdline)) {
		component, ok := strings.CutPrefix(field, "gohost.try=")
		if ok {
			log.Printf("GoHost init: GRUB booted the new %s once", component)
			return component
		}
	}
	return ""
}

// bootedSystem names what the node is running, for its status: the SHA-256
// of GoHost's own executable, and of the initramfs and kernel on the disk
// that this boot started from, the new one for try. It must run before the
// deploy API, which can replace them.
func bootedSystem(try string) (gohost, initramfs, kernel string) {
	executable, err := os.ReadFile("/init")
	if err != nil {
		log.Printf("GoHost init: read GoHost's executable: %v", err)
	} else {
		sum := sha256.Sum256(executable)
		gohost = hex.EncodeToString(sum[:])
	}
	initramfs, err = deploy.BootedSystem(releaseMount, try)
	if err != nil {
		log.Printf("GoHost init: read the boot file: %v", err)
	}
	kernel, err = deploy.BootedKernel(releaseMount, try)
	if err != nil {
		log.Printf("GoHost init: read the kernel: %v", err)
	}
	if gohost != "" {
		log.Printf("GoHost init: running GoHost %s", gohost)
	}
	if kernel != "" {
		log.Printf("GoHost init: booted kernel %s %s", kernelRelease(), kernel)
	}
	return gohost, initramfs, kernel
}

// kernelRelease asks the running kernel for its release, such as 7.3.7.
func kernelRelease() string {
	var name syscall.Utsname
	err := syscall.Uname(&name)
	if err != nil {
		log.Printf("GoHost init: ask the kernel for its release: %v", err)
		return ""
	}
	release := make([]byte, 0, len(name.Release))
	for _, c := range name.Release {
		if c == 0 {
			break
		}
		release = append(release, byte(c))
	}
	return string(release)
}

// applySettings makes the node what its settings say: its name, where its
// logs go, and the frontend on port 443, which answers 503 until an app runs.
// It runs once, at boot, or when ghost enrol sends a new node its settings.
func applySettings(ctx context.Context, stop context.CancelFunc, output io.Writer, apps *live.Apps, node settings.Node) error {
	appName.Store(&node.App)
	if node.Debug {
		// GoHost's request logging and the app both read this.
		os.Setenv("GOHOST_APP_DEBUG", "1")
		quietKernelConsole()
		logExt4Volumes()
	}
	if node.Name != "" {
		err := syscall.Sethostname([]byte(node.Name))
		if err != nil {
			log.Printf("GoHost init: set hostname: %v", err)
		}
	}
	if node.Private != "" {
		// Before the events below, since the log URL may be on the private network.
		prefix, err := settings.ParsePrivate(node.Private)
		if err == nil {
			err = configurePrivate(prefix)
		}
		if err != nil {
			log.Printf("GoHost network: no private address: %v", err)
		} else {
			log.Printf("GoHost network: private IPv4 %s %s", privateCard, prefix)
		}
	}
	// GoHost's events are printed, and also sent to the log URL if there is
	// one, under a source and with a key of GoHost's own for each app.
	options := events.Options{
		URL:    node.LogURL,
		Key:    node.LogKey,
		CA:     []byte(node.LogCA),
		Source: node.LogSource(),
		Node:   node.Name,
	}
	err := events.Setup(options)
	if err != nil {
		log.Printf("GoHost init: events: %v", err)
		// The system's CAs may be enough.
		options.CA = nil
		err = events.Setup(options)
		if err != nil {
			log.Printf("GoHost init: events: %v", err)
		}
	}
	if node.LogURL != "" {
		log.Printf("GoHost events: sending to %s", node.LogURL)
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.started", Message: "GoHost started"})
	if ip := guestIPv4(); ip != "" {
		os.Setenv("GOHOST_APP_IPV4", ip)
	}
	ingressOnly = node.Ingress
	if !node.Ingress && net.ParseIP(node.HTTPS) == nil {
		err := useTLSCache()
		if err != nil {
			return fmt.Errorf("HTTPS setup failed: %w", err)
		}
	}
	err = startFrontend(ctx, node.HTTPS, node.RedirectFrom, []byte(node.IngressCA), stop, apps)
	if err != nil {
		return fmt.Errorf("start HTTPS frontend: %w", err)
	}
	return nil
}

// bootRelease starts the selected release.
func bootRelease(apps *live.Apps) error {
	id, err := deploy.Selected(releaseMount)
	if errors.Is(err, deploy.ErrNoRelease) {
		// A new node. Nothing has gone wrong, so no event is sent.
		return err
	}
	if err != nil {
		events.Send(events.Event{Level: events.LevelError, Event: "supervisor.release_unavailable",
			Message: "No usable release is selected", Release: id, Attributes: events.ErrorAttributes(err)})
		return err
	}
	log.Printf("GoHost init: selected app release %s", id)
	err = apps.Boot(id)
	if err != nil {
		events.Send(events.Event{Level: events.LevelError, Event: "supervisor.app_start_failed",
			Message: "App did not start", Release: id, Attributes: events.ErrorAttributes(err)})
		return fmt.Errorf("start release %s: %w", id, err)
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_started", Message: "App started", Release: id})
	return nil
}

// exitOutputLines is how many of an app's last lines are reported when it
// exits unexpectedly or is rejected.
const exitOutputLines = 12

// appConfigDir is where a service finds its config, in memory and read-only.
const appConfigDir = "/run/config"

// mountAppConfig gives the service a private, read-only copy of its config.
// The copy is held in memory, and the service's user, uid, owns it. The
// caller is root in the service's own mount namespace.
func mountAppConfig(source string, uid int) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	const flags = syscall.MS_NODEV | syscall.MS_NOSUID | syscall.MS_NOEXEC
	err = syscall.Mount("ramfs", appConfigDir, "ramfs", flags, "mode=0500")
	if err != nil {
		return fmt.Errorf("mount: %w", err)
	}
	file := filepath.Join(appConfigDir, "env")
	err = os.WriteFile(file, data, 0400)
	if err != nil {
		return err
	}
	for _, path := range []string{file, appConfigDir} {
		err = os.Chown(path, uid, uid)
		if err != nil {
			return err
		}
	}
	err = syscall.Mount("", appConfigDir, "", flags|syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
	if err != nil {
		return fmt.Errorf("protect: %w", err)
	}
	return os.Setenv("GOHOST_CONFIG_FILE", file)
}

func execVolumeApp(id, allowed, config string) error {
	if !releaseID.MatchString(id) {
		return fmt.Errorf("invalid release ID")
	}
	ports, err := outbound.Parse(allowed)
	if err != nil {
		return fmt.Errorf("start release %s: %w", id, err)
	}
	return execRelease(filepath.Join(releaseMount, "releases", id), config, uids.App, ports)
}

// execRelease runs as root in a new mount namespace and becomes the release
// in src, as the user and group uid, with the release read-only at /app and
// the config file at config when that is not empty, able to connect to the
// TCP ports in ports and no others. It returns an error, and
// the release does not start, unless uid is the app's user or one for a
// service, and the process has become that user and no other.
func execRelease(src, config string, uid int, ports []int) error {
	if uid != uids.App {
		err := uids.CheckService(uid)
		if err != nil {
			return err
		}
	}
	if err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("make child mount namespace private: %w", err)
	}
	// Drop any release mounted at /app before this namespace was created.
	// Mounting onto a pruned release's deleted directory would fail.
	if err := syscall.Unmount("/app", syscall.MNT_DETACH); err != nil && err != syscall.EINVAL {
		return fmt.Errorf("clear app mount: %w", err)
	}
	if err := syscall.Mount(src, "/app", "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("mount app release: %w", err)
	}
	if err := syscall.Mount("", "/app", "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NODEV|syscall.MS_NOSUID, ""); err != nil {
		return fmt.Errorf("protect app release: %w", err)
	}
	if config != "" {
		err := mountAppConfig(config, uid)
		if err != nil {
			return fmt.Errorf("provide app config: %w", err)
		}
	}
	if err := os.Chdir("/app"); err != nil {
		return err
	}
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}
	if err := syscall.Setgid(uid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	// Nothing below may run as root, or as any user but the one asked for.
	if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != uid || syscall.Getegid() != uid {
		return fmt.Errorf("could not become user %d: running as user %d, group %d", uid, syscall.Geteuid(), syscall.Getegid())
	}
	return execApp(ports)
}

// launchApp starts a release, with the config file at config when that is not
// empty, which may connect to the TCP ports in ports. The app listens on a loopback port of its own, passed in PORT, so it
// needs no code for GoHost and a candidate can start beside the running
// release.
func launchApp(id, config string, ports []int, console io.Writer) (*live.Process, error) {
	args := []string{"--release-app", id, outbound.Format(ports)}
	if config != "" {
		args = append(args, config)
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, err
	}
	address := loopback(port)
	cmd := exec.Command("/init", args...)
	cmd.Env = append(os.Environ(), "PORT="+port)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	// Routine app output goes to the console only. The last lines are kept so
	// that an unexpected exit or a rejected release can report them.
	// Stdout and Stderr must be the same writer so that one goroutine copies both.
	tail := logbuffer.New(exitOutputLines)
	logs := tail.Writer("")
	output := io.MultiWriter(logs, console)
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Start()
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		err := cmd.Wait()
		logs.Flush()
		if err != nil {
			log.Printf("GoHost app %s: %v", id, err)
		}
		close(done)
	}()
	proxy := server.Proxy(address, ingressOnly)
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(shutdownWait):
			_ = cmd.Process.Kill()
			<-done
		}
		proxy.Transport.(*http.Transport).CloseIdleConnections()
	}
	return &live.Process{Handler: proxy, Transport: server.Transport(address), Done: done, Stop: stop, Output: tail.Lines}, nil
}
