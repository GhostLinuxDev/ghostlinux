//go:build linux

package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/live"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// nodeSettings are the node's settings, once it has them.
var nodeSettings atomic.Pointer[settings.Node]

// updatesDir is the update client's folder on the boot disk.
const updatesDir = "updates"

// runNode runs a node from its boot disk: its key, its settings and its
// releases are there. The deploy API starts whatever else fails, so that
// ghost can set the node up, or recover it with a deploy or a rollback.
func runNode(ctx context.Context, stop context.CancelFunc) {
	clock := newBootClock(deploy.ReadStopping(releaseMount))
	loadNodeIdentity()
	keyring := loadKeyring()
	apps := live.New(ctx, func(id string, candidate bool) (*live.Process, error) {
		return startRelease(deploy.Trust{App: settingsApp(), Keyring: keyring}, id, candidate)
	})
	defer apps.Shutdown()
	store := &deploy.Server{
		Root: releaseMount, Keyring: keyring, Activate: apps.Activate,
		Restarts: apps.Restarts, Logs: recentLogs.Lines, Handshakes: failedHandshakes,
		Relaxed: relaxedLimits, VolumeSpace: volumeSpace, Boot: &clock.times, Uptime: ipc.Uptime,
	}
	store.Services = &deploy.Services{Root: releaseMount + "/services", Keyring: keyring, New: func(name, kind string) deploy.Service {
		// A helper is kept among the services and never run.
		if kind == deploy.KindHelper {
			trust := deploy.Trust{App: name, Kind: deploy.KindHelper, Keyring: keyring}
			return deploy.NewHelper(filepath.Join(releaseMount+"/services", name), trust, func() {
				restartForHelper(store, apps, name)
			})
		}
		return NewService(ctx, name, keyring)
	}, VolumeSpace: volumeSpace}
	defer store.Services.Shutdown()
	store.Configure = func(node settings.Node) error {
		nodeSettings.Store(&node)
		return applySettings(node)
	}

	tried := host.boot.Tried
	configureTrust(store)
	store.BootError = bootReleases(store, apps, tried)
	clock.times.App = clock.stage()

	apps.Serve(activate)
	host.mu.Lock()
	var orphaned []*child
	for _, p := range host.inherited {
		if c := host.children[p.ID]; c != nil {
			if c.Service != "" {
				root := filepath.Join(store.Services.Root, c.Service)
				id, err := deploy.Selected(root)
				if err == nil && id == c.Release && store.App != "" {
					continue
				}
			}
			orphaned = append(orphaned, c)
		}
	}
	host.mu.Unlock()
	for _, c := range orphaned {
		// Init already scheduled the previous active app for retirement.
		// Other unclaimed apps were never serving traffic.
		if c.ID != host.boot.Active {
			c.stop()
		}
	}
	store.GoHost, store.Initramfs, store.Kernel = host.boot.GoHost, host.boot.Initramfs, host.boot.Kernel
	store.KernelRelease = kernelRelease()
	store.Restart = func() {
		restartRequested.Store(int64(ipc.Uptime()))

		stop()
	}
	clock.times.API = clock.stage()
	clock.log()
	listening := setupUpdates(ctx, store, tried)
	err := startDeployAPI(ctx, store, apps, listening)
	if err != nil {
		log.Printf("GoHost deploy: setup failed: %v", err)
	}
	<-ctx.Done()
}

// bootReleases leaves the API available even if enrolment or boot failed.
func bootReleases(store *deploy.Server, apps *live.Apps, tried bool) error {
	// Apps are told the release the node booted, which a release changes
	// only by restarting the node.
	if name := update.BootedRelease(filepath.Join(releaseMount, updatesDir), tried); name != "" {
		os.Setenv("GOHOST_RELEASE", name)
		log.Printf("GoHost init: running Ghost Linux %s", name)
	}

	node, bootErr := settings.Load(filepath.Join(releaseMount, deploy.SettingsFile))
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
func applySettings(node settings.Node) error {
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
	_, err = host.call(ipc.Request{Op: "configure", Name: node.Name, Private: node.Private, Version: os.Getenv("GOHOST_RELEASE"), Debug: node.Debug,
		Web: route.Config{Host: node.HTTPS, Redirects: node.RedirectFrom, Local: events.Local(node.LogURL), Plain: node.RedirectPort80}})
	return err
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
