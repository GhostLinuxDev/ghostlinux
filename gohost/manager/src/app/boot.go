//go:build linux

package app

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/crashloop"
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

// bootReleases leaves the API available even if enrolment or boot failed.
func bootReleases(store *deploy.Server, apps *live.Apps, tried bool) error {
	// The booted release changes only on restart.
	if name := update.BootedRelease(filepath.Join(releaseMount, updatesDir), tried); name != "" {
		os.Setenv("GOHOST_RELEASE", name)
		log.Printf("GoHost manager: running Ghost Linux %s", name)
	}

	node, bootErr := settings.Load(filepath.Join(releaseMount, deploy.SettingsFile))
	switch {
	case errors.Is(bootErr, settings.ErrNone):
		log.Print("GoHost manager: this node has no settings. Run ghost enrol.")
	case bootErr != nil:
		// The node takes new settings as if it had none.
		log.Printf("GoHost manager: the stored settings cannot be used, so run ghost enrol: %v", bootErr)
	default:
		store.App = node.App
		// Without a proxy the deploy API still runs.
		err := store.Configure(node)
		if err != nil {
			log.Printf("GoHost manager: %v", err)
		}
		bootErr = bootRelease(apps)
		if errors.Is(bootErr, deploy.ErrNoRelease) {
			log.Print("GoHost manager: no release has been deployed. Run ghost deploy.")
		} else if bootErr != nil {
			log.Printf("GoHost manager: no app is running: %v", bootErr)
		}
		store.Services.Boot()
	}
	return bootErr
}

// Apply settings at boot or enrolment. Return 503 until an app runs.
func applySettings(node settings.Node) error {
	nodeSettings.Store(&node)
	options := events.Options{
		URL:    node.LogURL,
		Key:    node.LogKey,
		CA:     []byte(node.LogCA),
		Source: node.LogSource(),
		Node:   node.Name,
	}
	err := events.Setup(options)
	if err != nil {
		log.Printf("GoHost manager: events: %v", err)
		// The system's CAs may be enough.
		options.CA = nil
		err = events.Setup(options)
		if err != nil {
			log.Printf("GoHost manager: events: %v", err)
		}
	}
	if node.LogURL != "" {
		log.Printf("GoHost events: sending to %s", node.LogURL)
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.started", Message: "GoHost started"})
	_, err = host.call(ipc.Request{Op: ipc.OpConfigure, Name: node.Name, Private: node.Private, Version: os.Getenv("GOHOST_RELEASE"), Debug: node.Debug,
		Web: route.Config{Host: node.HTTPS, Redirects: node.RedirectFrom, Local: events.Local(node.LogURL), Plain: node.RedirectPort80}})
	return err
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
	log.Printf("GoHost manager: selected app release %s", id)
	crashes := crashloop.Booted()
	if trial := host.boot.Trial; trial.Release == id {
		crashes = crashloop.Resume(time.Now(), trial.Deadline-ipc.Uptime(), trial.Exits)
	}
	err = apps.Boot(id, deploy.HealthFor(releaseMount, id), crashes)
	if err != nil {
		events.Send(events.Event{Level: events.LevelError, Event: "supervisor.app_start_failed",
			Message: "App did not start", Release: id, Attributes: events.ErrorAttributes(err)})
		return fmt.Errorf("start release %s: %w", id, err)
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_started", Message: "App started", Release: id})
	return nil
}
