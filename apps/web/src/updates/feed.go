// Package updates serves the project's channel files and manifests to nodes,
// once it has checked them and the files they name, and sends nodes to
// GitHub Releases for the files themselves. It holds no key and signs
// nothing: nodes check every signature themselves, so the most a server
// taken over can do is hold updates back.
package updates

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	// DefaultUpstream is where releases are published: GitHub's fixed
	// download URLs for the project's releases.
	DefaultUpstream = "https://github.com/GhostLinuxDev/ghostlinux/releases/download"
	// SyncEvery is how often the feed reads its upstream. A sync that finds
	// no change fetches only the channel files.
	SyncEvery = 5 * time.Minute

	maxChannelFile = 64 << 10
	maxManifest    = 256 << 10
	// maxReleaseFile bounds each file a manifest names, such as the image.
	maxReleaseFile = 256 << 20
)

// Channels are the channels the feed follows.
var Channels = []string{release.Testing, release.Stable}

// A Feed follows the project's channels on its upstream, and holds what it
// has checked in memory: it rebuilds it from the upstream when it starts.
type Feed struct {
	// Upstream is the base URL releases are read from.
	Upstream string
	HTTP     *http.Client
	// Keyring holds the keys that may sign releases.
	Keyring *keys.Keyring
	Now     func() time.Time

	// syncing allows one sync at a time.
	syncing sync.Mutex

	mu        sync.RWMutex
	channels  map[string]*channelFile
	manifests map[string]*manifestFile
	status    Status
}

// A channelFile is a channel file the feed serves.
type channelFile struct {
	data    []byte
	channel *release.Channel
}

// A manifestFile is a release whose manifest and files the feed checked.
type manifestFile struct {
	data     []byte
	manifest *release.Manifest
	checked  time.Time
}

// NewFeed returns a feed of upstream that trusts keyring.
func NewFeed(upstream string, client *http.Client, keyring *keys.Keyring) *Feed {
	return &Feed{Upstream: upstream, HTTP: client, Keyring: keyring, Now: time.Now,
		channels: map[string]*channelFile{}, manifests: map[string]*manifestFile{},
		status: Status{Channels: map[string]ChannelStatus{}}}
}

// Run syncs the feed now and then every SyncEvery, until ctx ends.
func (f *Feed) Run(ctx context.Context) {
	ticker := time.NewTicker(SyncEvery)
	defer ticker.Stop()
	for {
		err := f.Sync(ctx)
		if err != nil {
			slog.Warn("updates.sync_failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sync reads each channel's file from the upstream, and takes a new revision
// only once the release it names checks out.
func (f *Feed) Sync(ctx context.Context) error {
	f.syncing.Lock()
	defer f.syncing.Unlock()
	started := f.Now()
	var failures []error
	for _, name := range Channels {
		err := f.syncChannel(ctx, name)
		f.mu.Lock()
		state := f.status.Channels[name]
		state.Error = ""
		if err != nil {
			state.Error = err.Error()
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
		f.status.Channels[name] = state
		f.mu.Unlock()
	}
	err := errors.Join(failures...)
	f.mu.Lock()
	f.status.LastSync = started
	if err == nil {
		f.status.LastSuccess = started
	}
	f.mu.Unlock()
	return err
}

// syncChannel takes the upstream's file for a channel if it is signed, newer
// than the one the feed serves, and names a release that checks out.
func (f *Feed) syncChannel(ctx context.Context, name string) error {
	data, err := f.get(ctx, f.Upstream+"/channels/"+name+".json", maxChannelFile)
	if errors.Is(err, errNotFound) {
		// A channel nothing has been promoted to yet.
		return nil
	}
	if err != nil {
		return err
	}
	named, err := release.OpenChannel(data, f.Keyring)
	if err != nil {
		return err
	}
	f.mu.RLock()
	held := f.channels[name]
	f.mu.RUnlock()
	last := uint64(0)
	if held != nil {
		last = held.channel.Revision
		if named.Revision == last && bytes.Equal(data, held.data) {
			return nil
		}
	}
	err = named.Follows(name, last)
	if err != nil {
		return err
	}
	err = f.checkRelease(ctx, named)
	if err != nil {
		return fmt.Errorf("release %s: %w", named.Version, err)
	}
	f.mu.Lock()
	f.channels[name] = &channelFile{data: data, channel: named}
	f.status.Channels[name] = ChannelStatus{Revision: named.Revision, Version: named.Version.String()}
	f.mu.Unlock()
	slog.Info("updates.channel_moved", "channel", name, "revision", named.Revision, "version", named.Version.String())
	return nil
}

// checkRelease fetches the manifest the channel file names and every file it
// lists, and keeps the manifest once each file matches it. A release already
// checked is not fetched again.
func (f *Feed) checkRelease(ctx context.Context, named *release.Channel) error {
	tag := named.Version.Tag()
	f.mu.RLock()
	held := f.manifests[tag]
	f.mu.RUnlock()
	if held != nil && release.HashFile(held.data) == named.Manifest {
		return nil
	}
	data, err := f.get(ctx, f.Upstream+"/"+tag+"/manifest.json", maxManifest)
	if err != nil {
		return err
	}
	manifest, err := named.OpenManifest(data, f.Keyring)
	if err != nil {
		return err
	}
	for _, file := range manifest.Files {
		if file.Size > maxReleaseFile {
			return fmt.Errorf("%s is too large", file.Name)
		}
		err = f.checkFile(ctx, manifest, tag, file)
		if err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.manifests[tag] = &manifestFile{data: data, manifest: manifest, checked: f.Now()}
	f.mu.Unlock()
	return nil
}

// checkFile streams one file of a release from the upstream through its hash.
func (f *Feed) checkFile(ctx context.Context, manifest *release.Manifest, tag string, file release.File) error {
	body, err := f.open(ctx, f.Upstream+"/"+tag+"/"+file.Name)
	if err != nil {
		return err
	}
	defer body.Close()
	// One byte more than the manifest gives shows a longer file.
	return manifest.Check(file.Name, io.LimitReader(body, file.Size+1))
}

var errNotFound = errors.New("not found")

// get returns the body at url, if it is no longer than limit.
func (f *Feed) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	body, err := f.open(ctx, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is too large", url)
	}
	return data, nil
}

func (f *Feed) open(ctx context.Context, url string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := f.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotFound {
		response.Body.Close()
		return nil, errNotFound
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, response.Status)
	}
	return response.Body, nil
}

// channel returns the file the feed serves for a channel.
func (f *Feed) channel(name string) *channelFile {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.channels[name]
}

// manifest returns a release the feed checked, by its tag.
func (f *Feed) manifest(tag string) *manifestFile {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.manifests[tag]
}

// Status says what the feed last did and what each channel names.
type Status struct {
	LastSync    time.Time                `json:"last_sync,omitzero"`
	LastSuccess time.Time                `json:"last_success,omitzero"`
	Channels    map[string]ChannelStatus `json:"channels"`
}

// ChannelStatus is what the feed serves for one channel, and why its last
// sync failed, if it did.
type ChannelStatus struct {
	Revision uint64 `json:"revision,omitempty"`
	Version  string `json:"version,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Status returns a copy of the feed's status.
func (f *Feed) Status() Status {
	f.mu.RLock()
	defer f.mu.RUnlock()
	status := f.status
	status.Channels = map[string]ChannelStatus{}
	for name, state := range f.status.Channels {
		status.Channels[name] = state
	}
	return status
}

// A Release is one release the feed checked, as releases.json lists it.
type Release struct {
	Version  string         `json:"version"`
	Channels []string       `json:"channels,omitempty"`
	Manifest string         `json:"manifest"`
	Ghost    string         `json:"ghost"`
	Files    []release.File `json:"files"`
	Checked  time.Time      `json:"checked"`
	Notes    string         `json:"notes"`
}

// Releases lists the releases the feed checked, newest first.
func (f *Feed) Releases() []Release {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var list []Release
	for tag, held := range f.manifests {
		r := Release{Version: held.manifest.Version.String(), Manifest: release.HashFile(held.data),
			Ghost: held.manifest.Ghost, Files: held.manifest.Files, Checked: held.checked,
			Notes: "https://github.com/GhostLinuxDev/ghostlinux/releases/tag/" + tag}
		for _, name := range Channels {
			served := f.channels[name]
			if served != nil && served.channel.Version.Tag() == tag {
				r.Channels = append(r.Channels, name)
			}
		}
		list = append(list, r)
	}
	slices.SortFunc(list, func(a, b Release) int {
		va, _ := release.ParseVersion(a.Version)
		vb, _ := release.ParseVersion(b.Version)
		return vb.Compare(va)
	})
	return list
}

// A Named is the release one channel names now.
type Named struct {
	Channel string
	Version string
}

// Current returns the release each channel names, from the configured feed.
func Current() []Named {
	if feed == nil {
		return nil
	}
	feed.mu.RLock()
	defer feed.mu.RUnlock()
	var list []Named
	for _, name := range Channels {
		served := feed.channels[name]
		if served != nil {
			list = append(list, Named{Channel: name, Version: served.channel.Version.String()})
		}
	}
	return list
}
