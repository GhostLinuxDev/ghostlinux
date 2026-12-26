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
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/agent"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/certs"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/network"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/proxyhost"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// nodeSettings are the node's settings, once it has them.
var nodeSettings atomic.Pointer[settings.Node]

// updatesDir is the update client's folder on the boot disk.
const updatesDir = "updates"

// runNode runs a node from its boot disk: its key, its settings and its
// releases are there. The deploy API starts whatever else fails, so that
// ghost can set the node up, or recover it with a deploy or a rollback.
func runNode(ctx context.Context, stop context.CancelFunc, output io.Writer, disk string) {
	log.Print("GoHost storage: using the boot disk for app releases")
	err := bootdisk.Mount(disk)
	if err != nil {
		log.Printf("GoHost init: release setup failed: %v", err)
		<-ctx.Done()
		return
	}

	clock := newBootClock(deploy.ReadStopping(bootdisk.Root))
	clock.times.Disk = clock.stage()
	// A node may have to look up its collector or Let's Encrypt.
	err = prepareSystem()
	if err != nil {
		log.Printf("GoHost init: %v", err)
	}
	loadNodeIdentity()
	keyring := loadKeyring()
	apps := live.New(ctx, func(id string, candidate bool) (*live.Process, error) {
		return live.Start(deploy.Trust{App: settingsApp(), Keyring: keyring}, id, candidate, output)
	})
	defer apps.Shutdown()
	// store is the app's release store, made below.
	var store *deploy.Server
	services := &deploy.Services{Root: bootdisk.Services, Keyring: keyring, New: func(name, kind string) deploy.Service {
		// A helper is kept among the services and never run.
		if kind == deploy.KindHelper {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			return deploy.NewHelper(filepath.Join(bootdisk.Services, name), trust, func() {
				restartForHelper(store, apps, name)
			})
		}
		return agent.NewService(ctx, name, keyring, output)
	}, VolumeSpace: bootdisk.VolumeSpace}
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
	if name := update.BootedRelease(filepath.Join(bootdisk.Root, updatesDir), tried); name != "" {
		os.Setenv("GOHOST_RELEASE", name)
		log.Printf("GoHost init: running Ghost Linux %s", name)
	}

	app := ""
	node, bootErr := settings.Load(filepath.Join(bootdisk.Root, deploy.SettingsFile))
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
	store = &deploy.Server{Root: bootdisk.Root, App: app, Configure: configure, Keyring: keyring, Activate: apps.Activate,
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
	store.VolumeSpace = bootdisk.VolumeSpace
	built, err := builtRelease(builtTag)
	if err != nil {
		log.Printf("GoHost update: %v, so the node takes any release its channel names", err)
	}
	updates := &update.Client{
		Dir:     filepath.Join(bootdisk.Root, updatesDir),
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
	kernel, initramfs, err = deploy.Booted(bootdisk.Root, tried)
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

	if node.Debug {
		// GoHost's request logging and the app both read this.
		os.Setenv("GOHOST_APP_DEBUG", "1")
		quietKernelConsole()
		bootdisk.LogVolumes()
	}
	if node.Name != "" {
		err := syscall.Sethostname([]byte(node.Name))
		if err != nil {
			log.Printf("GoHost init: set hostname: %v", err)
		}
	}
	network.ConfigurePrivate(node.Private)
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
	network.SetAppIPv4()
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
	routes, err := proxyhost.Start(ctx, config, plainAddress(node.RedirectPort80, config.Local), certificate)
	if err != nil {
		return fmt.Errorf("start the proxy: %w", err)
	}
	runningProxy.Store(routes)
	apps.SetRouter(routes)
	return nil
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
	id, err := deploy.Selected(bootdisk.Root)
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
