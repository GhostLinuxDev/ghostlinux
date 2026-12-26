package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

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
	if c.AcceptChannel != nil && named.Channel == channel && named.Revision >= last {
		if err = c.AcceptChannel(data); err != nil {
			return nil, err
		}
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
	if staged != nil && (staged.Version != version || staged.Manifest != named.Manifest) {
		log.Printf("GoHost update: the %s channel names release %s, so the staged release %s is discarded", named.Channel, version, staged.Version)
		if staged.Version.Compare(version) >= 0 {
			events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.update_withdrawn",
				Message:    fmt.Sprintf("Release %s was withdrawn from the %s channel before it was installed", staged.Version, named.Channel),
				Attributes: events.Attributes(map[string]any{"version": staged.Version.String(), "channel_version": version.String()})})
		}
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
