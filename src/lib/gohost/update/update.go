// Package update is GoHost's update client. At boot and shortly before each
// window it fetches the signed channel file. When that names a newer release
// than the node runs, it downloads the release's kernel and initramfs, checks
// them against the release's signed manifest, and keeps them until the
// node's window, weekly or daily. In the window it restarts the node to boot
// both once together; the node keeps them only if its app runs again on
// them, and otherwise falls back to the files it had.
//
// It takes only what it can check: a channel file signed by a key the node's
// key lists let sign releases, with a higher revision than the last it took,
// a manifest whose hash the channel file gives, and files the manifest
// gives. Failed checks are retried during the window.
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
	// stagedDir holds a release's files and manifest, in the client's
	// folder, until the window.
	stagedDir = "staged"
)

const (
	// maxChannelFile and maxManifest bound what is read of those files.
	maxChannelFile = 64 << 10
	maxManifest    = 256 << 10
	// maxBootFile bounds a kernel or initramfs, as an upload's is bounded.
	maxBootFile = 16 << 20
	// FirstCheck is how long after boot the client first checks, once the
	// node's network and app are up.
	FirstCheck = 10 * time.Second
	// checkAhead gives the node time to download before the window opens.
	checkAhead = 10 * time.Minute
	// tick divides both checkAhead and the half-hour window settings.
	tick = 5 * time.Minute
	// failuresToReport is how many checks in a row must fail before each
	// further failure is sent as a warning.
	failuresToReport = 3
)

// Booted is what the node started from: the SHA-256 of its kernel and
// initramfs, and the release its GoHost was built as.
type Booted struct {
	Kernel, Initramfs string
	// Release is the release the running GoHost was built as, from the tag
	// it was built at, or zero for a build at no release tag. It says what
	// a node runs when no release the client installed gave it its files,
	// as when it booted an image.
	Release release.Version
}

// Client checks for releases and installs them in the window.
type Client struct {
	// AcceptChannel records the signed channel with PID 1 for installation.
	AcceptChannel func([]byte) error
	// Dir is the client's folder on the boot disk.
	Dir string
	// HTTP fetches the files. With NewHTTP set, each check replaces it with
	// one made for the node's settings then, which may name a CA.
	HTTP    *http.Client
	NewHTTP func(settings.Node) (*http.Client, error)
	// Keyring holds the key lists whose keys may sign releases.
	Keyring *keys.Keyring
	// Settings returns the node's current settings.
	Settings func() settings.Node
	// Booted is what the node started from.
	Booted Booted
	// Try puts a release's kernel and initramfs in place to boot once
	// together, and restarts the node. It refuses while the node is busy,
	// such as during an activation.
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

// Open reads the client's state, making its folder if need be, and settles
// what the last boot did: if the node restarted to try a release, it either
// runs that release now, when kept is true, or fell back from it.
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
		// The state is only a cache of what the channel and the disk say,
		// apart from the revisions, so a bad file is started afresh.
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
		// A local build that failed is not remembered: only a release can
		// come again through the channel.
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

// installed returns the release or build the node booted, or nil when it
// runs files that none it installed gave it.
func (c *Client) installed() *Installed {
	installed := c.state.Installed
	if installed == nil || installed.Kernel != c.Booted.Kernel || installed.Initramfs != c.Booted.Initramfs {
		return nil
	}
	return installed
}

// newer reports whether version is newer than the release the node runs.
// Any release is newer than files from no release, such as a local build's
// or an image built at no release tag.
func (c *Client) newer(version release.Version) bool {
	running, ok := c.running()
	return !ok || version.Compare(running) > 0
}

// Run checks the channel FirstCheck after boot, then follows the node's
// window. Align ticks to the clock so boot time and downloads don't shift
// the next check or restart.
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

// Tick checks once before each window, catching up if the window is already
// open. A failed check can retry on each tick while the window is open.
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
