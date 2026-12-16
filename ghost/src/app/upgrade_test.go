package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestUpgrade sends kernels and initramfs to an enrolled node behind the
// deploy API, always as a pair: a local build, a release named, and the
// release the node's channel names. The node's restart is a new deploy API
// and update client over the same store, as a boot is.
func TestUpgrade(t *testing.T) {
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
	bootFile := filepath.Join(store, "boot", "initramfs.cpio.gz")
	write(bootFile, []byte("\x1f\x8bfirst"))
	kernelFile := filepath.Join(store, "boot", "bzImage")
	write(kernelFile, bzImage("first"))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

	// boot serves a deploy API as a node that has just started does, with
	// an update client unless old is set.
	var live atomic.Pointer[http.Handler]
	var restarts atomic.Int32
	// broken makes the node answer nothing after its next restart.
	var broken atomic.Bool
	// badTry makes the next new pair fail to boot, so the node falls back.
	var badTry atomic.Bool
	// old makes the node's GoHost one with no update client.
	var old atomic.Bool
	var channel atomic.Value
	channel.Store(settings.ChannelNone)
	grubEnv := filepath.Join(store, "boot", "grub", "grubenv")
	var boot func()
	boot = func() {
		started := time.Now()
		// GRUB boots a new pair once, clearing try first.
		env, err := os.ReadFile(grubEnv)
		tried := err == nil && bytes.Contains(env, []byte("try=release\n"))
		write(grubEnv, []byte("cleared"))
		if badTry.Swap(false) {
			tried = false
		}
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: "gohost",
			Configure: func(settings.Node) error { return nil }, Uptime: func() time.Duration { return time.Since(started) },
			Restart: func() {
				restarts.Add(1)
				boot()
			}}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		api.Kernel, api.Initramfs, err = hostapi.Booted(store, tried)
		if err != nil {
			t.Error(err)
		}
		if tried {
			err = api.ConfirmTry()
			if err != nil {
				t.Error(err)
			}
		}
		if !old.Load() {
			client := &update.Client{Dir: filepath.Join(store, "updates"), Keyring: keyring,
				Settings: func() settings.Node {
					return settings.Node{App: "demo", UpdateChannel: channel.Load().(string)}
				},
				Booted: update.Booted{Kernel: api.Kernel, Initramfs: api.Initramfs}, Try: api.TryRelease}
			err = client.Open(tried)
			if err != nil {
				t.Error(err)
			}
			api.Release = client.Push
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
		if broken.Load() && restarts.Load() == 6 {
			http.Error(w, `{"error":"starting"}`, http.StatusServiceUnavailable)
			return
		}
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	hub := githubtest.New()
	originalDial, originalPoll, originalReleases := nodeclient.Dial, upgradePoll, projectReleases
	nodeclient.Dial, upgradePoll, projectReleases = pipes.dial, time.Millisecond, hub
	t.Cleanup(func() { nodeclient.Dial, upgradePoll, projectReleases = originalDial, originalPoll, originalReleases })
	answers(t)

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	local := upgradeOptions{local: true}
	// What make image built, in output/ at the module root.
	write(filepath.Join(dir, "go.mod"), []byte("module demo\n"))
	err = os.MkdirAll(filepath.Join(dir, "output"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "output", "initramfs-node.cpio.gz"), []byte("\x1f\x8bsecond"))
	write(filepath.Join(dir, "output", "bzImage"), bzImage("second"))
	expect := func(what string, kernel, initramfs []byte, count int32) {
		t.Helper()
		stored, err := os.ReadFile(kernelFile)
		if err != nil || !bytes.Equal(stored, kernel) {
			t.Fatalf("%s: the node's kernel is not the one expected: %v", what, err)
		}
		stored, err = os.ReadFile(bootFile)
		if err != nil || !bytes.Equal(stored, initramfs) {
			t.Fatalf("%s: the node's boot file is %q", what, stored)
		}
		if restarts.Load() != count {
			t.Fatalf("%s: %d restarts, want %d", what, restarts.Load(), count)
		}
	}

	// A node with no settings is enrolled first.
	err = runUpgrade(dir, app, options, local)
	if err == nil {
		t.Fatal("upgraded a node that is not enrolled")
	}
	expect("not enrolled", bzImage("first"), []byte("\x1f\x8bfirst"), 0)
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		config config.App
		choice upgradeOptions
	}{
		"local and a release":      {app, upgradeOptions{local: true, release: "2026.12.4"}},
		"a kernel without --local": {app, upgradeOptions{kernel: filepath.Join(dir, "output", "bzImage")}},
		"a bad release":            {app, upgradeOptions{release: "r12"}},
		"a missing file":           {app, upgradeOptions{local: true, kernel: filepath.Join(dir, "missing")}},
		"no channel":               {app, upgradeOptions{}},
		"a release not published":  {app, upgradeOptions{release: "2026.12.9"}},
		"a service's folder": {config.App{Name: "agent", Kind: config.KindService, Secrets: filepath.Join(dir, "credentials"),
			Hosts: app.Hosts}, local},
	} {
		err = runUpgrade(dir, test.config, options, test.choice)
		if err == nil {
			t.Errorf("%s: upgraded", name)
		}
	}
	// What is not a kernel is refused by the node.
	wrong := filepath.Join(dir, "app")
	write(wrong, []byte("an app"))
	err = runUpgrade(dir, app, options, upgradeOptions{local: true, kernel: wrong})
	if err == nil || !strings.Contains(err.Error(), "bzImage") {
		t.Errorf("sent an app as a kernel: %v", err)
	}
	expect("refused", bzImage("first"), []byte("\x1f\x8bfirst"), 0)

	// A local build sends both files with one restart, and the node reports
	// the build.
	err = runUpgrade(dir, app, options, local)
	if err != nil {
		t.Fatal(err)
	}
	expect("a local build", bzImage("second"), []byte("\x1f\x8bsecond"), 1)
	status, err := readHostStatus(app, "test", options)
	if err != nil || status.Updates == nil || !strings.HasPrefix(status.Updates.Build, "local-") || status.Updates.Running != "" {
		t.Fatalf("status after a local build: %+v, %v", status.Updates, err)
	}
	// The same pair again changes nothing.
	err = runUpgrade(dir, app, options, local)
	if err != nil {
		t.Fatal(err)
	}
	expect("the same build again", bzImage("second"), []byte("\x1f\x8bsecond"), 1)

	// --initramfs sends another boot file with the kernel make image built.
	next := filepath.Join(dir, "initramfs-other.cpio.gz")
	write(next, []byte("\x1f\x8bthird"))
	err = runUpgrade(dir, app, options, upgradeOptions{local: true, initramfs: next})
	if err != nil {
		t.Fatal(err)
	}
	expect("another boot file", bzImage("second"), []byte("\x1f\x8bthird"), 2)

	// A pair that does not boot leaves the node on both files it had.
	badTry.Store(true)
	write(filepath.Join(dir, "output", "bzImage"), bzImage("bad"))
	err = runUpgrade(dir, app, options, local)
	if err == nil || !strings.Contains(err.Error(), "fell back") {
		t.Fatalf("a pair that did not boot: %v", err)
	}
	expect("fell back", bzImage("second"), []byte("\x1f\x8bthird"), 3)

	// A release named is fetched, checked and sent whole.
	publish := func(text string) {
		t.Helper()
		version, _ := release.ParseVersion(text)
		kernel, initramfs := bzImage("release "+text), []byte("\x1f\x8brelease "+text)
		manifest, err := release.SignManifest(release.Manifest{Version: version, Ghost: "v0.1.0", Files: []release.File{
			{Name: systemrelease.Kernel, SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
			{Name: systemrelease.Initramfs, SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
		}}, keys.Ed25519Signer(private))
		if err != nil {
			t.Fatal(err)
		}
		hub.Releases[version.Tag()] = map[string][]byte{systemrelease.ManifestFile: manifest, systemrelease.Kernel: kernel, systemrelease.Initramfs: initramfs}
	}
	publish("2026.12.4")
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if err != nil {
		t.Fatal(err)
	}
	expect("a release", bzImage("release 2026.12.4"), []byte("\x1f\x8brelease 2026.12.4"), 4)
	status, err = readHostStatus(app, "test", options)
	if err != nil || status.Updates.Running != "2026.12.4" || status.Updates.Build != "" {
		t.Fatalf("status after a release: %+v, %v", status.Updates, err)
	}
	// The node runs it, so sending it again changes nothing.
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if err != nil {
		t.Fatal(err)
	}
	expect("the release again", bzImage("release 2026.12.4"), []byte("\x1f\x8brelease 2026.12.4"), 4)

	// With no options, ghost sends the release the node's channel names.
	publish("2026.12.5")
	channel.Store(release.Testing)
	boot()
	point := func(revision uint64, text string) {
		t.Helper()
		version, _ := release.ParseVersion(text)
		data, err := release.SignChannel(release.Channel{Channel: release.Testing, Revision: revision, Version: version,
			Manifest: release.HashFile(hub.Releases[version.Tag()][systemrelease.ManifestFile])}, keys.Ed25519Signer(private))
		if err != nil {
			t.Fatal(err)
		}
		hub.Releases[github.ChannelsRelease] = map[string][]byte{release.Testing + ".json": data}
	}
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err == nil || !strings.Contains(err.Error(), "no release is published") {
		t.Fatalf("a channel with no file: %v", err)
	}
	point(1, "2026.12.5")
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expect("the channel's release", bzImage("release 2026.12.5"), []byte("\x1f\x8brelease 2026.12.5"), 5)
	// A manifest replaced since the channel named it is refused.
	publish("2026.12.6")
	point(2, "2026.12.6")
	hub.Releases["r2026.12.6"][systemrelease.ManifestFile] = hub.Releases["r2026.12.4"][systemrelease.ManifestFile]
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err == nil {
		t.Fatal("sent a release whose manifest is not the one its channel names")
	}
	expect("a replaced manifest", bzImage("release 2026.12.5"), []byte("\x1f\x8brelease 2026.12.5"), 5)

	// A node that takes the pair and never answers again is a failure.
	broken.Store(true)
	// Long enough for the node's pause before it restarts.
	options.Timeout = time.Second
	err = runUpgrade(dir, app, options, local)
	if err == nil || !strings.Contains(err.Error(), "did not come back") || restarts.Load() != 6 {
		t.Fatalf("a node that did not come back: %v, %d restarts", err, restarts.Load())
	}
	broken.Store(false)

	// A GoHost with no update client is too old for this ghost, and is sent
	// nothing.
	options.Timeout = 10 * time.Second
	old.Store(true)
	boot()
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if !errors.Is(err, nodeclient.ErrOldImage) {
		t.Fatalf("an old GoHost: %v", err)
	}
}

// bzImage returns a file that passes for a kernel, with content.
func bzImage(content string) []byte {
	data := make([]byte, 0x400)
	data[0x1fe], data[0x1ff] = 0x55, 0xaa
	copy(data[0x202:], "HdrS")
	return append(data, content...)
}

func TestKernelName(t *testing.T) {
	if got := report.KernelName("7.3.7", "903af9ff638e"); got != "Linux 7.3.7, 903af9ff638e" {
		t.Errorf("with a release: %q", got)
	}
	if got := report.KernelName("", "903af9ff638e"); got != "903af9ff638e" {
		t.Errorf("without a release: %q", got)
	}
}

func TestBuiltFile(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "apps", "demo")
	err := os.MkdirAll(app, 0755)
	if err != nil {
		t.Fatal(err)
	}
	_, err = systemrelease.BuiltFile(app, builtInitramfs)
	if err == nil {
		t.Error("found a boot file with no go.mod above the app")
	}
	err = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	path, err := systemrelease.BuiltFile(app, builtInitramfs)
	if err != nil || path != filepath.Join(root, "output", "initramfs-node.cpio.gz") {
		t.Fatalf("boot file: %s, %v", path, err)
	}
	path, err = systemrelease.BuiltFile(app, builtKernel)
	if err != nil || path != filepath.Join(root, "output", "bzImage") {
		t.Fatalf("kernel: %s, %v", path, err)
	}
}

// TestUpgradeNeedsReleaseKey refuses an upgrade before it reaches any host
// when the key list does not let the deploy key sign releases.
func TestUpgradeNeedsReleaseKey(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "credentials")
	err := os.MkdirAll(filepath.Join(secrets, "deploy"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(secrets, "deploy", "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	kernel := filepath.Join(dir, "bzImage")
	err = os.WriteFile(kernel, bzImage("second"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	initramfs := filepath.Join(dir, "initramfs-node.cpio.gz")
	err = os.WriteFile(initramfs, []byte("\x1f\x8bsecond"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	originalDial := nodeclient.Dial
	nodeclient.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no network in this test")
	}
	t.Cleanup(func() { nodeclient.Dial = originalDial })
	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Timeout: time.Second, JSON: true}

	// Without a key list the node trusts its image's key, so ghost goes on
	// to the host.
	err = keylist.CheckReleaseKey(secrets)
	if err != nil {
		t.Fatalf("no key list: %v", err)
	}

	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	deploy := keys.Ed25519Signer(private).Public()
	writeList := func(version uint64, entry keys.Entry) {
		t.Helper()
		list := keys.List{Name: keylist.Name, Version: version, Keys: []keys.Entry{
			{Key: root.Public(), Scopes: []string{keys.ScopeRoot}}, entry,
		}}
		envelope, err := keys.SignList(list, root)
		if err != nil {
			t.Fatal(err)
		}
		err = keylist.Write(secrets, envelope, true)
		if err != nil {
			t.Fatal(err)
		}
	}

	writeList(1, keys.Entry{Key: deploy, Scopes: keys.DeployScopes})
	err = keylist.CheckReleaseKey(secrets)
	if err != nil {
		t.Fatalf("a deploy key with the release scope: %v", err)
	}

	for name, entry := range map[string]keys.Entry{
		"no release scope": {Key: deploy, Scopes: []string{keys.ScopeDeploy}, Apps: []string{"demo"}},
		"expired":          {Key: deploy, Scopes: keys.DeployScopes, Expires: time.Now().Add(-time.Hour)},
	} {
		writeList(2, entry)
		err = runUpgrade(dir, app, options, upgradeOptions{local: true, kernel: kernel, initramfs: initramfs})
		if err == nil || !strings.Contains(err.Error(), "sign releases") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("reached a host with a key that may not sign releases")
	}
}
