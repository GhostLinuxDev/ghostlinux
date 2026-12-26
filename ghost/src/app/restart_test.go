package app

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testkeys"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestRestart restarts an enrolled node behind the deploy API. The node's
// restart is a new deploy API over the same store, as a boot is.
func TestRestart(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "credentials")
	store := filepath.Join(dir, "store")
	for _, path := range []string{filepath.Join(store, "releases"), filepath.Join(store, "boot")} {
		testutil.NoError(t, os.MkdirAll(path, 0700))
	}
	public, _ := testkeys.DeployKey(t, secrets)
	keyring := bakedKeyring(t, testkeys.GiveKeyList(t, secrets))
	node, err := identity.Load(filepath.Join(store, "identity"))
	testutil.NoError(t, err)

	var live atomic.Pointer[http.Handler]
	var restarts atomic.Int32
	// oldGoHost makes the node a GoHost too old for this ghost, which has no
	// update client.
	var oldGoHost atomic.Bool
	var boot func(started time.Time, times *hostapi.BootTimes)
	boot = func(started time.Time, times *hostapi.BootTimes) {
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: "gohost",
			Configure: func(settings.Node) error { return nil }, Boot: times, Uptime: func() time.Duration { return time.Since(started) }}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		if !oldGoHost.Load() {
			api.Updates = noUpdates
		}
		api.Restart = func() {
			restarts.Add(1)
			boot(time.Now(), &hostapi.BootTimes{Stopping: 100})
		}
		handler := api.Handler()
		live.Store(&handler)
	}
	// The node has been up for an hour.
	boot(time.Now().Add(-time.Hour), &hostapi.BootTimes{Kernel: 900})
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	serveTLS(t, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*live.Load()).ServeHTTP(w, r)
	}))
	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", HTTPS: "app.example.com"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	answers(t)
	testutil.NoError(t, runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()}))

	service := config.App{Name: "agent", Kind: config.KindService, Secrets: filepath.Join(dir, "credentials"), Hosts: app.Hosts}
	err = runRestart(service, options)
	if err == nil || restarts.Load() != 0 {
		t.Fatalf("restarted from a service's folder: %v", err)
	}
	result, err := restartHost(app, "test", options)
	testutil.NoError(t, err)
	if restarts.Load() != 1 {
		t.Fatalf("the node restarted %d times", restarts.Load())
	}
	if result.Times.Stopping != 100 || result.Times.Total <= 0 {
		t.Fatalf("times: %+v", result.Times)
	}
	// A second restart takes a new one-time value, and works too.
	err = runRestart(app, options)
	if err != nil || restarts.Load() != 2 {
		t.Fatalf("a second restart: %v, %d restarts", err, restarts.Load())
	}

	// A GoHost too old for this ghost is told to upgrade first.
	oldGoHost.Store(true)
	boot(time.Now(), &hostapi.BootTimes{})
	err = runRestart(app, options)
	if !errors.Is(err, nodeclient.ErrOldImage) || restarts.Load() != 2 {
		t.Fatalf("restarted an old GoHost: %v", err)
	}
}
