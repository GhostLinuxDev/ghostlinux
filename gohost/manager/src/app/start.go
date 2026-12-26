//go:build linux

package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// exitOutputLines is how many of an app's last lines are reported when it
// exits unexpectedly or is rejected.
const exitOutputLines = 12

// Start verifies the release, prepares its files and starts the app on a
// loopback port of its own, alongside any currently serving release.
func startRelease(trust deploy.Trust, id string, candidate bool) (*live.Process, error) {
	// Checked at every start, not only on upload, so a release whose
	// files changed on the disk does not run.
	release, err := trust.Release(releaseMount, id)
	if err != nil {
		return nil, fmt.Errorf("verify release %s: %w", id, err)
	}
	helpers, err := selectHelpers(release.Helpers, trust.Keyring)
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
	config := deploy.ConfigPath(releaseMount, candidate)
	var data []byte
	if config != "" {
		data, err = os.ReadFile(config)
		if err != nil {
			return nil, err
		}
	}
	tail := logbuffer.New(exitOutputLines)
	logs := tail.Writer("")
	c, err := host.start(ipc.Request{Op: "start", Release: id, Config: data, Volume: volume, Helpers: helpers, Candidate: candidate}, logs)
	if err != nil {
		return nil, err
	}
	address := fmt.Sprintf("127.0.0.1:%d", c.Port)
	done := make(chan struct{})
	go func() { <-c.done; logs.Flush(); close(done) }()
	return &live.Process{Limits: release.Limits, Address: address, Transport: healthTransport(address), Done: done, Stop: c.stop, Retire: c.retire, Output: tail.Lines}, nil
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

// selectHelpers returns the release to mount for each helper an app's
// release lists, as name:release, after checking it as a service's release
// is checked at every start. An app does not start without a helper it lists.
func selectHelpers(listed []string, keyring *keys.Keyring) ([]string, error) {
	var helpers []string
	for _, name := range listed {
		// A helper's store is among the services', and its signed manifest
		// says that it is a helper: a service is never mounted as one.
		root := filepath.Join(releaseMount+"/services", name)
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
