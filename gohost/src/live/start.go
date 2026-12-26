//go:build linux

package live

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/agent"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/sandbox"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// exitOutputLines is how many of an app's last lines are reported when it
// exits unexpectedly or is rejected.
const exitOutputLines = 12

// Start verifies the release, prepares its files and starts the app on a
// loopback port of its own, alongside any currently serving release.
func Start(trust deploy.Trust, id string, candidate bool, output io.Writer) (*Process, error) {
	// Checked at every start, not only on upload, so a release whose
	// files changed on the disk does not run.
	release, err := trust.Release(bootdisk.Root, id)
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
	volume, err := bootdisk.MountVolume(bootdisk.Root, candidate, uids.App)
	if err != nil {
		return nil, fmt.Errorf("start release %s: %w", id, err)
	}
	config := deploy.ConfigPath(bootdisk.Root, candidate)
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, err
	}
	staged, err := sandbox.StageConfig(config, uids.App)
	if err != nil {
		return nil, fmt.Errorf("provide app config: %w", err)
	}
	address := net.JoinHostPort("127.0.0.1", port)
	cmd := sandbox.App(id, staged, volume, helpers)
	cmd.Env = Environment(port)

	// Routine app output goes to the console only. The last lines are kept so
	// that an unexpected exit or a rejected release can report them.
	// Stdout and Stderr must be the same writer so that one goroutine copies both.
	tail := logbuffer.New(exitOutputLines)
	logs := tail.Writer("")
	output = io.MultiWriter(logs, output)
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Start()
	if err != nil {
		os.RemoveAll(staged)
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		err := cmd.Wait()
		logs.Flush()
		if err != nil {
			log.Printf("GoHost app %s: %v", id, err)
		}
		close(done)
	}()
	if staged != "" {
		go sandbox.ExpireConfig(staged, done)
	}
	stop := func() { agent.Stop("app", cmd, done, agent.ShutdownWait) }
	return &Process{Limits: release.Limits, Address: address, Transport: healthTransport(address), Done: done, Stop: stop, Output: tail.Lines}, nil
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
		root := filepath.Join(bootdisk.Services, name)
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

// freeLoopbackPort picks a port for an app process to listen on. Each process
// gets its own, so a candidate can start beside the running release.
func freeLoopbackPort() (string, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), nil
}
