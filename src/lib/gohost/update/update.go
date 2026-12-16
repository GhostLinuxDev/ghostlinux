// Package update is GoHost's update client. Once a day it fetches the signed
// file of the channel the node follows, and when that names a newer release
// than the node runs, it downloads the release's kernel and initramfs, checks
// them against the release's signed manifest, and keeps them until the
// node's window, weekly or daily. In the window it restarts the node to boot
// both once together; the node keeps them only if its app runs again on
// them, and otherwise falls back to the files it had.
//
// It takes only what it can check: a channel file signed by a key the node's
// key lists let sign releases, with a higher revision than the last it took,
// a manifest whose hash the channel file gives, and files the manifest
// gives. Anything missing or wrong means trying again the next day.
package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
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
	// CheckEvery is how often the client checks its channel.
	CheckEvery = 24 * time.Hour
	// tick is how often the client looks at the clock.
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

	mu        sync.Mutex
	state     State
	nextCheck time.Time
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

// Running returns the release the node runs, or false when it runs files
// from no release, such as a local build's or an image built at no release
// tag.
func (c *Client) Running() (release.Version, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running()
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

// Run checks the channel FirstCheck after boot and then once a day, and
// installs a staged release in the window, until ctx ends. A restart is
// how to make a node check now.
func (c *Client) Run(ctx context.Context) {
	first := time.NewTimer(FirstCheck)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
		c.Tick(ctx)
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Tick(ctx)
		}
	}
}

// Tick checks the channel if a check is due, and installs a staged release
// if the node is in its window.
func (c *Client) Tick(ctx context.Context) {
	node := c.Settings()
	if node.Channel() == settings.ChannelNone {
		return
	}
	now := c.Now()
	c.mu.Lock()
	due := !now.Before(c.nextCheck)
	if due {
		c.nextCheck = now.Add(CheckEvery + rand.N(time.Hour))
	}
	c.mu.Unlock()
	if due {
		err := c.Check(ctx, node)
		if err != nil {
			log.Printf("GoHost update: %v", err)
		}
	}
	if node.Window().Contains(now) {
		err := c.install()
		if err != nil {
			log.Printf("GoHost update: %v", err)
			events.Send(events.Event{Level: events.LevelError, Event: "gohost.upgrade_failed",
				Message: "Could not start the staged release", Attributes: events.ErrorAttributes(err)})
		}
	}
}

// Check fetches the channel's file from the first of the node's update URLs
// that has one the client can take, and stages the release it names if
// that is newer than the node runs.
func (c *Client) Check(ctx context.Context, node settings.Node) error {
	channel := node.Channel()
	if c.NewHTTP != nil {
		client, err := c.NewHTTP(node)
		if err != nil {
			return err
		}
		c.HTTP = client
	}
	// The check is recorded when it ends, with the time it started, so
	// that a check under way is not taken for one that failed.
	started := c.Now()
	c.mu.Lock()
	last := c.state.Revisions[channel]
	c.mu.Unlock()

	var failures []error
	for _, base := range node.URLs() {
		named, err := c.fetchChannel(ctx, base, channel, last)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", base, err))
			continue
		}
		err = c.follow(ctx, base, named, started)
		c.mu.Lock()
		c.state.LastCheck = started
		saveErr := saveState(c.Dir, c.state)
		c.mu.Unlock()
		return errors.Join(err, saveErr)
	}
	err := errors.Join(failures...)
	c.mu.Lock()
	c.state.LastCheck = started
	c.state.Failures++
	failed := c.state.Failures
	saveErr := saveState(c.Dir, c.state)
	c.mu.Unlock()
	if failed >= failuresToReport {
		events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.update_check_failed",
			Message:    fmt.Sprintf("The %s channel could not be checked %d times in a row", channel, failed),
			Attributes: events.ErrorAttributes(err)})
	}
	return errors.Join(err, saveErr)
}

// fetchChannel returns the channel file at base, if a key in the keyring
// signed it and its revision is no older than last. The same revision as
// last is the file the client already took.
func (c *Client) fetchChannel(ctx context.Context, base, channel string, last uint64) (*release.Channel, error) {
	data, err := c.get(ctx, base+"/channels/"+channel+".json", maxChannelFile)
	if err != nil {
		return nil, err
	}
	named, err := release.OpenChannel(data, c.Keyring)
	if err != nil {
		return nil, err
	}
	if named.Revision == last && named.Channel == channel {
		return named, nil
	}
	err = named.Follows(channel, last)
	if err != nil {
		return nil, err
	}
	return named, nil
}

// follow records the channel file's revision, discards a staged release the
// channel no longer leads to, and stages the release it names when that is
// newer than the node runs.
func (c *Client) follow(ctx context.Context, base string, named *release.Channel, started time.Time) error {
	c.mu.Lock()
	if c.state.Revisions == nil {
		c.state.Revisions = map[string]uint64{}
	}
	c.state.Revisions[named.Channel] = named.Revision
	c.state.LastSuccess, c.state.Failures = started, 0
	version := named.Version
	c.state.Newest = &version
	staged := c.state.Staged
	if staged != nil && (staged.Version.Compare(version) > 0 || staged.Version == version && staged.Manifest != named.Manifest) {
		log.Printf("GoHost update: the %s channel names release %s, so the staged release %s is discarded", named.Channel, version, staged.Version)
		events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.update_withdrawn",
			Message:    fmt.Sprintf("Release %s was withdrawn from the %s channel before it was installed", staged.Version, named.Channel),
			Attributes: events.Attributes(map[string]any{"version": staged.Version.String(), "channel_version": version.String()})})
		c.discardStaged()
		staged = nil
	}
	want := c.newer(version) && staged == nil && (c.state.Failed == nil || *c.state.Failed != version)
	err := saveState(c.Dir, c.state)
	c.mu.Unlock()
	if err != nil || !want {
		return err
	}
	return c.stage(ctx, base, named)
}

// stage downloads the release the channel file names and its manifest, and
// checks them, before recording it as staged.
func (c *Client) stage(ctx context.Context, base string, named *release.Channel) error {
	prefix := base + "/" + named.Version.Tag() + "/"
	data, err := c.get(ctx, prefix+manifestFile, maxManifest)
	if err != nil {
		return err
	}
	manifest, err := named.OpenManifest(data, c.Keyring)
	if err != nil {
		return err
	}
	dir := filepath.Join(c.Dir, stagedDir)
	for _, name := range []string{KernelFile, InitramfsFile} {
		file, ok := manifest.File(name)
		if !ok {
			return fmt.Errorf("release %s has no %s", named.Version, name)
		}
		if file.Size > maxBootFile {
			return fmt.Errorf("release %s's %s is too large", named.Version, name)
		}
		body, err := c.get(ctx, prefix+name, file.Size)
		if err != nil {
			return err
		}
		err = manifest.Check(name, bytes.NewReader(body))
		if err != nil {
			return err
		}
		err = writeFile(filepath.Join(dir, name), body)
		if err != nil {
			return err
		}
	}
	err = writeFile(filepath.Join(dir, manifestFile), data)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Staged = &Staged{Version: named.Version, Manifest: named.Manifest}
	err = saveState(c.Dir, c.state)
	if err != nil {
		return err
	}
	log.Printf("GoHost update: staged release %s for the window", named.Version)
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.update_staged",
		Message:    "Release " + named.Version.String() + " is ready for the update window",
		Attributes: events.Attributes(map[string]any{"version": named.Version.String(), "channel": named.Channel})})
	return nil
}

// install starts the staged release, checking its files again first, since
// they have sat on the disk.
func (c *Client) install() error {
	c.mu.Lock()
	staged := c.state.Staged
	c.mu.Unlock()
	if staged == nil {
		return nil
	}
	kernel, initramfs, err := c.readStaged(staged)
	if err != nil {
		c.mu.Lock()
		c.discardStaged()
		saveErr := saveState(c.Dir, c.state)
		c.mu.Unlock()
		return errors.Join(fmt.Errorf("the staged release %s was discarded: %w", staged.Version, err), saveErr)
	}
	return c.try(staged.Version, kernel, initramfs)
}

// readStaged returns the staged kernel and initramfs once they match the
// staged manifest.
func (c *Client) readStaged(staged *Staged) (kernel, initramfs []byte, err error) {
	dir := filepath.Join(c.Dir, stagedDir)
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return nil, nil, err
	}
	if release.HashFile(data) != staged.Manifest {
		return nil, nil, errors.New("its manifest changed on the disk")
	}
	manifest, err := release.OpenManifest(data, c.Keyring)
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	for _, name := range []string{KernelFile, InitramfsFile} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		err = manifest.Check(name, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		files[name] = body
	}
	return files[KernelFile], files[InitramfsFile], nil
}

// Push installs a release or a local build that ghost upgrade sent, as one
// fetched would be, apart from the channel: its manifest must be signed by a
// key that may sign releases, and the files must match it. A release must be
// newer than the one the node runs. A local build is taken whatever the node
// runs. It records the release or build as being tried, and returns its name,
// such as release 2026.12.4, if the caller may put the files in place and
// restart.
func (c *Client) Push(manifestData, kernel, initramfs []byte) (string, error) {
	manifest, err := release.OpenManifest(manifestData, c.Keyring)
	if err != nil {
		return "", err
	}
	for name, body := range map[string][]byte{KernelFile: kernel, InitramfsFile: initramfs} {
		err = manifest.Check(name, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if manifest.Build == "" && !c.newer(manifest.Version) {
		running, _ := c.running()
		return "", fmt.Errorf("the node runs release %s, which is not older than %s", running, manifest.Version)
	}
	return manifest.Name(), c.recordTrying(Installed{Version: manifest.Version, Build: manifest.Build}, kernel, initramfs)
}

// try records the release as being tried and asks the node to boot it.
func (c *Client) try(version release.Version, kernel, initramfs []byte) error {
	c.mu.Lock()
	err := c.recordTrying(Installed{Version: version}, kernel, initramfs)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("GoHost update: restarting to run release %s", version)
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.upgrade_started",
		Message:    "Restarting to run release " + version.String(),
		Attributes: events.Attributes(map[string]any{"version": version.String()})})
	err = c.Try(kernel, initramfs)
	if err != nil {
		// The node did not restart, so it is not trying the release.
		c.mu.Lock()
		c.state.Trying = nil
		saveErr := saveState(c.Dir, c.state)
		c.mu.Unlock()
		return errors.Join(err, saveErr)
	}
	return nil
}

// recordTrying records trying, a release or a build, as being tried with
// kernel and initramfs.
func (c *Client) recordTrying(trying Installed, kernel, initramfs []byte) error {
	trying.Kernel, trying.Initramfs = release.HashFile(kernel), release.HashFile(initramfs)
	c.state.Trying = &trying
	return saveState(c.Dir, c.state)
}

// discardStaged forgets the staged release and removes its files.
func (c *Client) discardStaged() {
	c.state.Staged = nil
	for _, name := range []string{KernelFile, InitramfsFile, manifestFile} {
		err := os.Remove(filepath.Join(c.Dir, stagedDir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("GoHost update: remove the staged %s: %v", name, err)
		}
	}
}

// get fetches url, refusing a body over limit bytes.
func (c *Client) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", url, limit)
	}
	return body, nil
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
