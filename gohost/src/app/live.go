//go:build linux

package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"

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
	store := &deploy.Server{
		Root: bootdisk.Root, Keyring: keyring, Activate: apps.Activate,
		Restarts: apps.Restarts, Logs: recentLogs.Lines, Handshakes: failedHandshakes,
		Relaxed: relaxedLimits, VolumeSpace: bootdisk.VolumeSpace, Boot: &clock.times, Uptime: uptime,
	}
	store.Services = &deploy.Services{Root: bootdisk.Services, Keyring: keyring, New: func(name, kind string) deploy.Service {
		// A helper is kept among the services and never run.
		if kind == deploy.KindHelper {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			return deploy.NewHelper(filepath.Join(bootdisk.Services, name), trust, func() {
				restartForHelper(store, apps, name)
			})
		}
		return agent.NewService(ctx, name, keyring, output)
	}, VolumeSpace: bootdisk.VolumeSpace}
	defer store.Services.Shutdown()
	store.Configure = func(node settings.Node) error {
		nodeSettings.Store(&node)
		return applySettings(ctx, apps, node)
	}

	// Hashing the system takes a moment, so it runs beside the app's start
	// and delays neither it nor the deploy API, which services expect to find.
	tried := triedRelease()
	booted := make(chan system, 1)
	go func() { booted <- bootedSystem(tried) }()
	store.BootError = bootReleases(store, apps, tried)
	clock.times.App = clock.stage()
	store.Claim = newClaim(keyring, output)
	running := <-booted
	store.GoHost, store.Initramfs, store.Kernel = running.gohost, running.initramfs, running.kernel
	store.KernelRelease = running.release
	store.Restart = func() {
		restartRequested.Store(int64(uptime()))
		restarting.Store(true)
		stop()
	}
	clock.times.API = clock.stage()
	clock.log()
	listening := setupUpdates(ctx, store, tried)
	err = startDeployAPI(ctx, store, apps, listening)
	if err != nil {
		log.Printf("GoHost deploy: setup failed: %v", err)
	}
	<-ctx.Done()
}

// bootReleases leaves the API available even if enrolment or boot failed.
func bootReleases(store *deploy.Server, apps *live.Apps, tried bool) error {
	// Apps are told the release the node booted, which a release changes
	// only by restarting the node.
	if name := update.BootedRelease(filepath.Join(bootdisk.Root, updatesDir), tried); name != "" {
		os.Setenv("GOHOST_RELEASE", name)
		log.Printf("GoHost init: running Ghost Linux %s", name)
	}

	node, bootErr := settings.Load(filepath.Join(bootdisk.Root, deploy.SettingsFile))
	switch {
	case errors.Is(bootErr, settings.ErrNone):
		log.Print("GoHost init: this node has no settings. Run ghost enrol.")
	case bootErr != nil:
		// The node takes new settings as if it had none.
		log.Printf("GoHost init: the stored settings cannot be used, so run ghost enrol: %v", bootErr)
	default:
		store.App = node.App
		// Without a proxy the deploy API still runs.
		err := store.Configure(node)
		if err != nil {
			log.Printf("GoHost init: %v", err)
		}
		bootErr = bootRelease(apps)
		if errors.Is(bootErr, deploy.ErrNoRelease) {
			log.Print("GoHost init: no release has been deployed. Run ghost deploy.")
		} else if bootErr != nil {
			log.Printf("GoHost init: no app is running: %v", bootErr)
		}
		store.Services.Boot()
	}
	return bootErr
}

// applySettings makes the node what its settings say: its name, where its
// logs go, and the proxy on port 443, which answers 503 until an app runs.
// It runs once, at boot, or when ghost enrol sends a new node its settings.
func applySettings(ctx context.Context, apps *live.Apps, node settings.Node) error {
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
	if !store.ListsHelper(name) {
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
