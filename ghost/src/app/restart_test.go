package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	hostapi "github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestRestart restarts an enrolled node behind the deploy API. The node's
// restart is a new deploy API over the same store, as a boot is.
func TestRestart(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials", "deploy")
	store := filepath.Join(dir, "store")
	for _, path := range []string{credentials, filepath.Join(store, "releases"), filepath.Join(store, "boot")} {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(credentials, "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	keyring := bakedKeyring(t, giveKeyList(t, filepath.Dir(credentials)))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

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
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial, originalPoll := nodeclient.Dial, restartPoll
	nodeclient.Dial, restartPoll = pipes.dial, time.Millisecond
	t.Cleanup(func() { nodeclient.Dial, restartPoll = originalDial, originalPoll })

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := deployOptions{host: "test", timeout: 10 * time.Second, asJSON: true}
	answers(t)
	err = enrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}

	service := config.App{Name: "agent", Kind: config.KindService, Secrets: filepath.Join(dir, "credentials"), Hosts: app.Hosts}
	err = restart(service, options)
	if err == nil || restarts.Load() != 0 {
		t.Fatalf("restarted from a service's folder: %v", err)
	}
	result, err := restartHost(app, "test", options)
	if err != nil {
		t.Fatal(err)
	}
	if restarts.Load() != 1 {
		t.Fatalf("the node restarted %d times", restarts.Load())
	}
	if result.Times.Stopping != 100 || result.Times.Total <= 0 {
		t.Fatalf("times: %+v", result.Times)
	}
	// A second restart takes a new one-time value, and works too.
	err = restart(app, options)
	if err != nil || restarts.Load() != 2 {
		t.Fatalf("a second restart: %v, %d restarts", err, restarts.Load())
	}

	// A GoHost too old for this ghost is told to upgrade first.
	oldGoHost.Store(true)
	boot(time.Now(), &hostapi.BootTimes{})
	err = restart(app, options)
	if !errors.Is(err, nodeclient.ErrOldImage) || restarts.Load() != 2 {
		t.Fatalf("restarted an old GoHost: %v", err)
	}
}

func TestMeasureRestart(t *testing.T) {
	boot := nodeclient.BootTimes{Stopping: 1200, Kernel: 900, Disk: 100, App: 2200, API: 100}
	uptime := int64(3800)
	// ghost heard back 10.5s after the node agreed, 500ms after its API was
	// ready.
	times := measureRestart(10500*time.Millisecond, nodeclient.Status{Boot: boot, UptimeMS: uptime})
	// 10s to the API, less 0.25s waiting, 1.2s stopping and 3.3s booting.
	if times.Total != 10000 || times.BeforeKernel != 5250 {
		t.Fatalf("times: %+v", times)
	}
	want := "back in 10.0s: stopping 1.2s, firmware and GRUB about 5.2s, kernel and DHCP 0.9s, disk 0.1s, settings and app 2.2s, deploy API 0.1s"
	if times.String() != want {
		t.Errorf("got  %s\nwant %s", times, want)
	}
	// Without a record of the stop, nothing is said of it.
	boot.Stopping = 0
	times = measureRestart(10500*time.Millisecond, nodeclient.Status{Boot: boot, UptimeMS: uptime})
	if times.String() != "back in 10.0s: kernel and DHCP 0.9s, disk 0.1s, settings and app 2.2s, deploy API 0.1s" {
		t.Errorf("without stopping: %s", times)
	}
}
