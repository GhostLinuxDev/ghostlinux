//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/certs"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// appName is the app this node runs, from its settings. It is empty until
// the node has them.
var appName atomic.Pointer[string]

// nodeSettings are the node's settings, once it has them.
var nodeSettings atomic.Pointer[settings.Node]

// updatesDir is the update client's folder on the boot disk.
const updatesDir = "updates"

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
	err = prepareSystem()
	if err != nil {
		log.Printf("GoHost init: %v", err)
	}
	loadNodeIdentity()
	keyring := loadKeyring()
	apps := live.New(ctx, func(id string, candidate bool) (*live.Process, error) {
		// Checked at every start, not only on upload, so a release whose
		// files changed on the disk does not run.
		trust := deploy.Trust{Keyring: keyring}
		if name := appName.Load(); name != nil {
			trust.App = *name
		}
		release, err := trust.Release(releaseMount, id)
		if err != nil {
			return nil, fmt.Errorf("verify release %s: %w", id, err)
		}
		helpers, err := selectHelpers(release.Helpers, keyring)
		if err != nil {
			return nil, fmt.Errorf("start release %s: %w", id, err)
		}
		// The volume is the host's, named in the deploy, not the release's.
		// Mounted here, by GoHost, so that a release does not start without
		// it: starting with no data would be worse.
		volume, err := deploy.VolumeName(releaseMount, candidate)
		if err != nil {
			return nil, fmt.Errorf("start release %s: %w", id, err)
		}
		if volume != "" {
			_, err = useVolume(volume, uids.App)
			if err != nil {
				return nil, fmt.Errorf("start release %s: %w", id, err)
			}
		}
		process, err := launchApp(id, deploy.ConfigPath(releaseMount, candidate), volume, helpers, output)
		if err != nil {
			return nil, err
		}
		// The proxy applies these to requests once it routes to the release.
		process.Limits = release.Limits
		return process, nil
	})
	defer apps.Shutdown()
	// store is the app's release store, made below.
	var store *deploy.Server
	services := &deploy.Services{Root: servicesDir, Keyring: keyring, New: func(name, kind string) deploy.Service {
		// A helper is kept among the services and never run.
		if kind == deploy.KindHelper {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			return deploy.NewHelper(filepath.Join(servicesDir, name), trust, func() {
				restartForHelper(store, apps, name)
			})
		}
		return newService(ctx, name, keyring, output)
	}, VolumeSpace: volumeSpace}
	defer services.Shutdown()
	configure := func(node settings.Node) error {
		nodeSettings.Store(&node)
		return applySettings(ctx, stop, output, apps, node)
	}

	// Hashing the system takes a moment, so it runs beside the app's start
	// and delays neither it nor the deploy API, which services expect to find.
	tried := triedRelease()
	type system struct{ gohost, initramfs, kernel string }
	booted := make(chan system, 1)
	go func() {
		gohost, initramfs, kernel := bootedSystem(tried)
		booted <- system{gohost, initramfs, kernel}
	}()

	// Apps are told the release the node booted, which a release changes
	// only by restarting the node.
	if name := update.BootedRelease(filepath.Join(releaseMount, updatesDir), tried); name != "" {
		os.Setenv("GOHOST_RELEASE", name)
		log.Printf("GoHost init: running Ghost Linux %s", name)
	}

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
		// Without a proxy the deploy API still runs.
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
	store = &deploy.Server{Root: releaseMount, App: app, Configure: configure, Keyring: keyring, Activate: apps.Activate,
		Restarts: apps.Restarts, Logs: recentLogs.Lines, BootError: bootErr, Services: services}
	store.Claim = newClaim(keyring, output)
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
	store.Handshakes = failedHandshakes
	store.Relaxed = relaxedLimits
	store.VolumeSpace = volumeSpace
	built, err := builtRelease(builtTag)
	if err != nil {
		log.Printf("GoHost update: %v, so the node takes any release its channel names", err)
	}
	updates := &update.Client{
		Dir:     filepath.Join(releaseMount, updatesDir),
		NewHTTP: updateClient,
		Keyring: keyring,
		Settings: func() settings.Node {
			node := nodeSettings.Load()
			if node == nil {
				// A node with no settings has no operator to choose for it.
				return settings.Node{UpdateChannel: settings.ChannelNone}
			}
			return *node
		},
		Booted: update.Booted{Kernel: running.kernel, Initramfs: running.initramfs, Release: built},
		Try:    store.TryRelease,
	}
	store.Release = updates.Push
	store.Updates = func() any { return updates.Status() }
	// A node that reaches its deploy API on a new file keeps it, before the
	// API takes an upload that could replace that file. One that does not
	// runs its current files at the next boot. A release is kept only if
	// the app that ran before runs again on it, too.
	listening := func() {
		kept := false
		appFailed := bootErr != nil && !errors.Is(bootErr, settings.ErrNone) && !errors.Is(bootErr, deploy.ErrNoRelease)
		switch {
		case tried && appFailed:
			log.Printf("GoHost init: the app did not start on the new release, so the node restarts on the files it had: %v", bootErr)
			events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_app_failed",
				Message: "The app did not start on the new release, so the node falls back", Attributes: events.ErrorAttributes(bootErr)})
			go func() {
				events.Flush(5 * time.Second)
				store.Restart()
			}()
			return
		case tried:
			err := store.ConfirmTry()
			if err != nil {
				log.Printf("GoHost init: keep the new kernel and initramfs: %v", err)
			} else {
				log.Print("GoHost init: the new kernel and initramfs booted, and are now the current ones")
				kept = true
			}
		}
		err := updates.Open(kept)
		if err != nil {
			log.Printf("GoHost update: no automatic upgrades: %v", err)
		} else {
			go updates.Run(ctx)
		}
		err = store.InstallBootLoader(bootLoaderSource)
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

// triedRelease reports whether GRUB booted a new kernel and initramfs once,
// from gohost.try=release on the kernel command line.
func triedRelease() bool {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log.Printf("GoHost init: read the kernel command line: %v", err)
		return false
	}
	for _, field := range strings.Fields(string(cmdline)) {
		if field == "gohost.try="+intent.ComponentRelease {
			log.Print("GoHost init: GRUB booted the new kernel and initramfs once")
			return true
		}
	}
	return false
}

// bootedSystem names what the node is running, for its status: the SHA-256
// of GoHost's own executable, and of the kernel and initramfs on the disk
// that this boot started from, the new ones when tried. It must run before
// the deploy API, which can replace them.
func bootedSystem(tried bool) (gohost, initramfs, kernel string) {
	executable, err := os.ReadFile("/init")
	if err != nil {
		log.Printf("GoHost init: read GoHost's executable: %v", err)
	} else {
		sum := sha256.Sum256(executable)
		gohost = hex.EncodeToString(sum[:])
	}
	kernel, initramfs, err = deploy.Booted(releaseMount, tried)
	if err != nil {
		log.Printf("GoHost init: read %v", err)
	}
	if gohost != "" && builtTag != "" {
		log.Printf("GoHost init: running GoHost %s, built at %s", gohost, builtTag)
	} else if gohost != "" {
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
// logs go, and the proxy on port 443, which answers 503 until an app runs.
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
	// A node reached by IP address serves the certificate its deploy API
	// serves. Every other gets Let's Encrypt's.
	var certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if net.ParseIP(node.HTTPS) != nil {
		certificate = nodeCertificate()
	} else {
		err := useTLSCache()
		if err != nil {
			return fmt.Errorf("HTTPS setup failed: %w", err)
		}
		certificate = certs.Certificates(node.HTTPS, node.RedirectFrom)
		go certs.Watch(ctx, certificate, append([]string{node.HTTPS}, node.RedirectFrom...))
	}
	config := contact.Config{Host: node.HTTPS, Redirects: node.RedirectFrom, Local: events.Local(node.LogURL)}
	routes, err := startProxy(ctx, config, plainAddress(node.RedirectPort80, config.Local), certificate)
	if err != nil {
		return fmt.Errorf("start the proxy: %w", err)
	}
	apps.SetRouter(routes)
	return nil
}

// selectHelpers returns the release to mount for each helper an app's
// release lists, as name:release, after checking it as a service's release
// is checked at every start. An app does not start without a helper it lists.
func selectHelpers(listed []string, keyring *keys.Keyring) ([]string, error) {
	var helpers []string
	for _, name := range listed {
		// A helper's store is among the services', and its signed manifest
		// says that it is a helper: a service is never mounted as one.
		root := filepath.Join(servicesDir, name)
		id, err := deploy.Selected(root)
		if errors.Is(err, deploy.ErrNoRelease) {
			return nil, fmt.Errorf("the release lists the helper %s, which this node does not have", name)
		}
		if err == nil {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			err = trust.Verify(root, id)
		}
		if err != nil {
			return nil, fmt.Errorf("helper %s: %w", name, err)
		}
		helpers = append(helpers, name+":"+id)
	}
	return helpers, nil
}

// restartForHelper starts the app again when its running release lists the
// helper called name, which has a new release selected, so that the app
// runs that one. The app has no health check here: a helper that breaks it
// is put right with ghost rollback, run for the helper.
func restartForHelper(store *deploy.Server, apps *live.Apps, name string) {
	if store == nil || !store.ListsHelper(name) {
		return
	}
	log.Printf("GoHost services: restarting the app for a new release of the helper %s", name)
	err := apps.Restart()
	if err != nil {
		log.Printf("GoHost services: the app did not restart for the helper %s: %v", name, err)
		events.Send(events.Event{Level: events.LevelError, Event: "supervisor.app_restart_failed",
			Message: "App did not restart for a new helper release", Attributes: events.ErrorAttributes(err)})
	}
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

// execVolumeApp runs in the child that starts an app's release. volume is
// the attached volume it names, which GoHost has mounted, or "". helpers are
// the helper releases its supervisor chose for it, each as name:release.
func execVolumeApp(id, config, volume string, helpers []string) error {
	if !apprelease.ValidName(id) {
		return fmt.Errorf("invalid release ID")
	}
	data, err := volumePath(volume)
	if err != nil {
		return err
	}
	if len(helpers) > deploy.MaxHelpers {
		return fmt.Errorf("too many helpers")
	}
	mounts := map[string]string{}
	for _, helper := range helpers {
		name, release, found := strings.Cut(helper, ":")
		if !found || !apprelease.ValidName(name) || !apprelease.ValidName(release) || mounts[name] != "" {
			return fmt.Errorf("invalid helper %q", helper)
		}
		mounts[name] = filepath.Join(servicesDir, name, "releases", release, "app")
	}
	return execRelease(filepath.Join(releaseMount, "releases", id), config, uids.App, mounts, data)
}

// volumePath returns where GoHost mounted the volume called name, for the
// child that starts a release, or "" for no volume.
func volumePath(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if !apprelease.ValidName(name) {
		return "", fmt.Errorf("invalid volume name %q", name)
	}
	return filepath.Join(volumesDir, name), nil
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
	err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, "")
	if err != nil {
		return fmt.Errorf("make child mount namespace private: %w", err)
	}
	err = enterReleaseRoot(src, config, service, helpers, data)
	if err != nil {
		return err
	}
	err = becomeUser(uid)
	if err != nil {
		return err
	}
	err = checkReleaseRoot(service)
	if err != nil {
		return err
	}
	return execApp()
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

// launchApp starts a release, with a copy of the config file at config when
// that is not empty, which the release may read for configLife after it
// starts. The app listens on a loopback port of its own, passed in PORT, so it
// needs no code for GoHost and a candidate can start beside the running
// release. volume is the attached volume it names, or "". helpers are the
// helper releases it may run, each as name:release.
func launchApp(id, config, volume string, helpers []string, console io.Writer) (*live.Process, error) {
	staged := ""
	if config != "" {
		var err error
		staged, err = stageConfig(config, uids.App)
		if err != nil {
			return nil, fmt.Errorf("provide app config: %w", err)
		}
	}
	// The config folder and the volume are always given, empty for none, so
	// that the helpers follow them.
	args := append([]string{"--release-app", id, staged, volume}, helpers...)
	port, err := freeLoopbackPort()
	if err != nil {
		os.RemoveAll(staged)
		return nil, err
	}
	address := loopback(port)
	cmd := exec.Command("/init", args...)
	cmd.Env = appEnvironment(port)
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
		os.RemoveAll(staged)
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
	if staged != "" {
		go expireConfig(staged, done)
	}
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(shutdownWait):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	return &live.Process{Address: address, Transport: healthTransport(address), Done: done, Stop: stop, Output: tail.Lines}, nil
}

// healthTransport reaches the release at address for GoHost's health checks,
// whatever host a check names. The proxy has its own transport for requests.
func healthTransport(address string) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
}

// updateClient returns the HTTP client the update client fetches with: the
// public CAs, and the node's update CA if its settings give one.
func updateClient(node settings.Node) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if node.UpdateCA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(node.UpdateCA)) {
			return nil, errors.New("the update CA holds no certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: 5 * time.Minute, Transport: transport}, nil
}
