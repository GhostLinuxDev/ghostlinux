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

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/crashloop"
	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

const exitOutputLines = 12

// Start verifies and launches a release on its own loopback port alongside the
// active release.
func startRelease(trust deploy.Trust, id string, launch live.Launch) (*live.Process, error) {
	// Recheck on every start to catch changes since upload.
	release, err := trust.Release(releaseMount, id)
	if err != nil {
		return nil, fmt.Errorf("verify release %s: %w", id, err)
	}
	helpers, err := selectHelpers(release.Helpers, trust.Keyring, launch)
	if err != nil {
		return nil, fmt.Errorf("start release %s: %w", id, err)
	}
	// The deploy selects the host's volume. Fail startup rather than run
	// without its data.
	volume, err := deploy.VolumeName(releaseMount, launch.Candidate)
	if err != nil {
		return nil, fmt.Errorf("start release %s: %w", id, err)
	}
	config := deploy.ConfigPath(releaseMount, launch.Candidate)
	var data []byte
	if config != "" {
		data, err = os.ReadFile(config)
		if err != nil {
			return nil, err
		}
	}
	tail := logbuffer.New(exitOutputLines)
	logs := tail.Writer("")
	request := ipc.Request{
		Op: ipc.OpStart, Release: id, Config: data, Volume: volume, Helpers: helpers,
		Candidate: launch.Candidate || launch.Helper != "",
	}
	if launch.Candidate {
		request.RollbackWindow = crashloop.Window
	}
	c, err := host.start(request, logs)
	if err != nil {
		return nil, err
	}
	address := fmt.Sprintf("127.0.0.1:%d", c.Port)
	done := make(chan struct{})
	process := &live.Process{ID: c.ID, Helpers: release.Helpers, Limits: release.Limits, Transport: healthTransport(address), Done: done, Stop: c.stop, Output: tail.Lines}
	go func() {
		<-c.done
		logs.Flush()
		process.ExitSummary = c.summary
		close(done)
	}()
	return process, nil
}

// Probe the release address regardless of the Host header.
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

// Verify every required helper on startup and return name:release pairs. Missing
// helpers prevent startup.
func selectHelpers(listed []string, keyring *keys.Keyring, launch live.Launch) ([]string, error) {
	var helpers []string
	for _, name := range listed {
		// Check signed kind because helpers share service storage.
		root := filepath.Join(releaseMount+"/services", name)
		id := launch.HelperRelease
		var err error
		if name != launch.Helper {
			id, err = deploy.Selected(root)
		}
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
