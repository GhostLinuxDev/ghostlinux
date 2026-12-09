package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	hostapi "github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// testBzImage returns a file that passes for a kernel, with content.
func testBzImage(content string) []byte {
	data := make([]byte, 0x400)
	data[0x1fe], data[0x1ff] = 0x55, 0xaa
	copy(data[0x202:], "HdrS")
	return append(data, content...)
}

// TestUpgradeWholeRelease sends a release as one to a node whose GoHost has
// an update client, which boots its kernel and initramfs together, and sends
// nothing to a node whose GoHost cannot take one.
func TestUpgradeWholeRelease(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials", "deploy")
	store := filepath.Join(dir, "store")
	for _, path := range []string{credentials, filepath.Join(store, "releases"), filepath.Join(store, "boot", "grub")} {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		err := os.WriteFile(path, data, 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(credentials, "key"), private.Seed())
	secrets := filepath.Dir(credentials)
	keyring := bakedKeyring(t, giveKeyList(t, secrets))
	write(filepath.Join(store, "boot", "initramfs.cpio.gz"), []byte("\x1f\x8bfirst"))
	write(filepath.Join(store, "boot", "bzImage"), testBzImage("first"))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

	// The release, signed with the deploy key.
	kernel, initramfs := testBzImage("release"), []byte("\x1f\x8brelease")
	version, _ := release.ParseVersion("2026.12.4")
	manifest, err := release.SignManifest(release.Manifest{Version: version, Ghost: "v0.1.0", Files: []release.File{
		{Name: update.KernelFile, SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
		{Name: update.InitramfsFile, SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
	}}, keys.Ed25519Signer(private))
	if err != nil {
		t.Fatal(err)
	}

	// boot serves a deploy API as a node that has just started does, with
	// an update client when withClient is set.
	var live atomic.Pointer[http.Handler]
	var withClient atomic.Bool
	grubEnv := filepath.Join(store, "boot", "grub", "grubenv")
	var boot func()
	boot = func() {
		started := time.Now()
		try := ""
		env, err := os.ReadFile(grubEnv)
		if err == nil && bytes.Contains(env, []byte("try=release\n")) {
			try = intent.ComponentRelease
		}
		write(grubEnv, []byte("cleared"))
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: "gohost " + try,
			Configure: func(settings.Node) error { return nil }, Uptime: func() time.Duration { return time.Since(started) },
			Restart: func() { boot() }}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		api.Initramfs, err = hostapi.BootedSystem(store, try)
		if err == nil {
			api.Kernel, err = hostapi.BootedKernel(store, try)
		}
		if err != nil {
			t.Error(err)
		}
		if try != "" {
			err = api.ConfirmTry(try)
			if err != nil {
				t.Error(err)
			}
		}
		if withClient.Load() {
			client := &update.Client{Dir: filepath.Join(store, "updates"), Keyring: keyring,
				Settings: func() settings.Node { return settings.Node{App: "demo", UpdateChannel: settings.ChannelNone} },
				Booted:   update.Booted{Kernel: api.Kernel, Initramfs: api.Initramfs}, Try: api.TryRelease}
			err = client.Open(try != "")
			if err != nil {
				t.Error(err)
			}
			api.Release = func(m, k, i []byte) (string, error) {
				v, err := client.Push(m, k, i)
				return v.String(), err
			}
			api.Updates = func() any { return client.Status() }
		}
		handler := api.Handler()
		live.Store(&handler)
	}
	boot()
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial, originalPoll := dialHost, upgradePoll
	dialHost, upgradePoll = pipes.dial, time.Millisecond
	t.Cleanup(func() { dialHost, upgradePoll = originalDial, originalPoll })
	answers(t)

	config := appConfig{Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{"test": {Address: "127.0.0.1:44678"}}}
	options := deployOptions{timeout: 10 * time.Second, asJSON: true}
	err = enrol(dir, config, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}
	whole := wholeRelease{version: version, manifest: manifest}
	files := []upgradeFile{
		{name: intent.ComponentGoHost, data: initramfs, hash: release.HashFile(initramfs)},
		{name: intent.ComponentKernel, data: kernel, hash: release.HashFile(kernel)},
	}

	// A GoHost with no update client is sent nothing.
	_, taken, err := upgradeReleaseHost(dir, config, "test", whole, files, options)
	if err != nil || taken {
		t.Fatalf("an old GoHost: taken %v: %v", taken, err)
	}

	withClient.Store(true)
	boot()
	result, taken, err := upgradeReleaseHost(dir, config, "test", whole, files, options)
	if err != nil || !taken || !result.Restarted || result.Kernel != release.HashFile(kernel) || result.Initramfs != release.HashFile(initramfs) {
		t.Fatalf("upgrade: taken %v, %+v: %v", taken, result, err)
	}
	current, err := os.ReadFile(filepath.Join(store, "boot", "bzImage"))
	if err != nil || !bytes.Equal(current, kernel) {
		t.Fatal("the release's kernel is not the current one")
	}

	// The node now runs the release, so sending it again changes nothing.
	result, taken, err = upgradeReleaseHost(dir, config, "test", whole, files, options)
	if err != nil || !taken || result.Restarted {
		t.Fatalf("again: taken %v, %+v: %v", taken, result, err)
	}
}
