// Package update checks signed channels after boot and before each update window,
// retrying failures during the window. For newer releases it verifies the channel
// revision, manifest hash and signed file hashes. It boots the kernel and
// initramfs together once and falls back unless the app recovers.
package update

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// The release's files a node boots, by their names in a release.
const (
	KernelFile    = "bzImage"
	InitramfsFile = "initramfs-node.cpio.gz"
	manifestFile  = "manifest.json"
	// Hold verified files and their manifest until the update window.
	stagedDir = "staged"
)

const (
	// maxChannelFile and maxManifest bound what is read of those files.
	maxChannelFile = 64 << 10
	maxManifest    = 256 << 10
	// maxBootFile bounds a kernel or initramfs, as an upload's is bounded.
	maxBootFile = 16 << 20
	// FirstCheck allows time for networking and app startup.
	FirstCheck = 10 * time.Second
	// checkAhead gives the node time to download before the window opens.
	checkAhead = 10 * time.Minute
	// tick divides both checkAhead and the half-hour window settings.
	tick = 5 * time.Minute
	// Delay warnings until checks fail repeatedly.
	failuresToReport = 3
)

// Booted records both boot files' SHA-256 hashes and GoHost's build version.
type Booted struct {
	Kernel, Initramfs string
	// Release supplies the image version when no installed pair matches.
	// Untagged builds use zero.
	Release release.Version
}

// Client checks for releases and installs them in the window.
type Client struct {
	// AcceptChannel records the signed channel with PID 1 for installation.
	AcceptChannel func([]byte) error
	// Dir is the client's folder on the boot disk.
	Dir string
	// NewHTTP refreshes HTTP for each check using current CA settings.
	HTTP    *http.Client
	NewHTTP func(settings.Node) (*http.Client, error)
	// Keyring holds the key lists whose keys may sign releases.
	Keyring *keys.Keyring
	// Settings returns the node's current settings.
	Settings func() settings.Node
	// Booted is what the node started from.
	Booted Booted
	// Try stages one trial boot and restarts unless the node is busy.
	Try func(kernel, initramfs []byte) error
	// Now is the clock, time.Now unless a test sets it.
	Now func() time.Time

	mu    sync.Mutex
	state State

	// Run calls Tick serially. A new boot always gets a fresh check.
	lastAttempt time.Time
	lastChannel string
	retry       bool
}

// Open loads state and resolves any trial boot as installed or rolled back
// according to kept.
func (c *Client) Open(kept bool) error {
	if c.Now == nil {
		c.Now = time.Now
	}
	err := os.MkdirAll(filepath.Join(c.Dir, stagedDir), 0700)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state, err = loadState(c.Dir)
	if err != nil {
		// Reset corrupt state. Only revision history cannot be
		// reconstructed from the channel and disk.
		log.Printf("GoHost update: the update state cannot be read, so it starts afresh: %v", err)
		c.state = State{}
	}
	trying := c.state.Trying
	if trying == nil {
		return nil
	}
	c.state.Trying = nil
	runs := kept && trying.Kernel == c.Booted.Kernel && trying.Initramfs == c.Booted.Initramfs
	if runs {
		c.state.Installed = trying
		if c.state.Staged != nil && c.state.Staged.Version.Compare(trying.Version) <= 0 {
			c.discardStaged()
		}
		log.Printf("GoHost update: now running %s", trying.name())
		events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.upgraded",
			Message:    "Upgraded to " + trying.name(),
			Attributes: events.Attributes(trying.attributes())})
	} else {
		// Failed local builds cannot recur via a channel.
		if trying.Build == "" {
			failed := trying.Version
			c.state.Failed = &failed
			if c.state.Staged != nil && c.state.Staged.Version == failed {
				c.discardStaged()
			}
		}
		log.Printf("GoHost update: %s did not run, so the node fell back to the files it had", trying.name())
		events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_fell_back",
			Message:    "The upgrade to " + trying.name() + " did not run, so the node fell back",
			Attributes: events.Attributes(trying.attributes())})
	}
	return saveState(c.Dir, c.state)
}

func (c *Client) running() (release.Version, bool) {
	installed := c.installed()
	if installed != nil && installed.Build == "" {
		return installed.Version, true
	}
	if !c.Booted.Release.IsZero() {
		return c.Booted.Release, true
	}
	return release.Version{}, false
}

// Return nil for boot files outside the client's installation history.
func (c *Client) installed() *Installed {
	installed := c.state.Installed
	if installed == nil || installed.Kernel != c.Booted.Kernel || installed.Initramfs != c.Booted.Initramfs {
		return nil
	}
	return installed
}

// Treat any release as newer than an unversioned build.
func (c *Client) newer(version release.Version) bool {
	running, ok := c.running()
	return !ok || version.Compare(running) > 0
}

// Run checks after FirstCheck and aligns ticks to wall time so boot and download
// delays can't shift the window.
func (c *Client) Run(ctx context.Context) {
	timer := time.NewTimer(FirstCheck)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			c.Tick(ctx)
			now := c.Now()
			timer.Reset(now.Truncate(tick).Add(tick).Sub(now))
		}
	}
}

// Tick catches up on missed checks and retries failures within the window.
func (c *Client) Tick(ctx context.Context) {
	node := c.Settings()
	channel := node.Channel()
	if channel == settings.ChannelNone {
		return
	}
	now := c.Now()
	window := node.Window()
	checkAt := window.Next(now).Add(-checkAhead)
	due := !now.Before(checkAt) && (c.lastAttempt.Before(checkAt) || c.lastChannel != channel)
	if c.lastAttempt.IsZero() || due || (c.retry && window.Contains(now)) {
		c.lastAttempt, c.lastChannel = now, channel
		err := c.Check(ctx, node)
		c.retry = err != nil
		if err != nil {
			log.Printf("GoHost update: %v", err)
			return
		}
	}
	// A download can outlast the window or a change of settings.
	if window.Contains(c.Now()) {
		current := c.Settings()
		if current.Channel() != channel || current.Window() != window {
			return
		}
		err := c.install()
		if err != nil {
			log.Printf("GoHost update: %v", err)
			events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_failed",
				Message: "Could not start the staged release", Attributes: events.ErrorAttributes(err)})
		}
	}
}

// Status is what the client tells ghost status.
type Status struct {
	Channel string           `json:"channel"`
	Window  string           `json:"window"`
	Running *release.Version `json:"running,omitempty"`
	// Build is the local build the node runs, in place of a release.
	Build     string           `json:"build,omitempty"`
	Newest    *release.Version `json:"newest,omitempty"`
	Staged    *release.Version `json:"staged,omitempty"`
	Failed    *release.Version `json:"failed,omitempty"`
	LastCheck time.Time        `json:"last_check,omitzero"`
	// LastSuccess is when a check last got a channel file it could take.
	LastSuccess time.Time `json:"last_success,omitzero"`
}

// Status reports what the client knows.
func (c *Client) Status() Status {
	node := c.Settings()
	c.mu.Lock()
	defer c.mu.Unlock()
	status := Status{Channel: node.Channel(), Window: node.Window().String(), Newest: c.state.Newest, Failed: c.state.Failed,
		LastCheck: c.state.LastCheck, LastSuccess: c.state.LastSuccess}
	if running, ok := c.running(); ok {
		status.Running = &running
	}
	if installed := c.installed(); installed != nil {
		status.Build = installed.Build
	}
	if c.state.Staged != nil {
		staged := c.state.Staged.Version
		status.Staged = &staged
	}
	return status
}
