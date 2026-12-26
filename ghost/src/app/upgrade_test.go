package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testkeys"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

func TestUpgrade(t *testing.T) {
	// TestUpgrade sends kernels and initramfs to an enrolled node behind the
	// deploy API, always as a pair: a local build, a release named, and the
	// release the node's channel names. The node's restart is a new deploy API
	// and update client over the same store, as a boot is.
	t.Run("upgrade", func(t *testing.T) {
		dir := t.TempDir()
		secrets := filepath.Join(dir, "credentials")
		store := filepath.Join(dir, "store")
		for _, path := range []string{filepath.Join(store, "releases"), filepath.Join(store, "boot", "grub")} {
			testutil.NoError(t, os.MkdirAll(path, 0700))
		}
		public, private := testkeys.DeployKey(t, secrets)
		write := func(path string, data []byte) {
			t.Helper()
			testutil.NoError(t, os.WriteFile(path, data, 0600))
		}
		keyring := bakedKeyring(t, testkeys.GiveKeyList(t, secrets))
		bootFile := filepath.Join(store, "boot", "initramfs.cpio.gz")
		write(bootFile, []byte("\x1f\x8bfirst"))
		kernelFile := filepath.Join(store, "boot", "bzImage")
		write(kernelFile, bzImage("first"))
		node, err := identity.Load(filepath.Join(store, "identity"))
		testutil.NoError(t, err)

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
		// A node restarts a moment after it agrees to, which may be after a
		// test that failed has ended and its files are gone: it stays off then.
		var power sync.Mutex
		off := false
		t.Cleanup(func() {
			power.Lock()
			defer power.Unlock()
			off = true
		})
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
					power.Lock()
					defer power.Unlock()
					if off {
						return
					}
					restarts.Add(1)
					boot()
				}}
			stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
			if err == nil {
				api.App = stored.App
			}
			files := bootfiles.Store{Root: store}
			api.Install = func(k, i, m []byte, p intent.Signed) error { return files.Stage(k, i) }
			api.Kernel, api.Initramfs, err = bootfiles.Booted(store, tried)
			if err != nil {
				t.Error(err)
			}
			if tried {
				err = files.ConfirmTry()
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
		serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
		deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
		serveTLS(t, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if broken.Load() && restarts.Load() == 6 {
				http.Error(w, `{"error":"starting"}`, http.StatusServiceUnavailable)
				return
			}
			(*live.Load()).ServeHTTP(w, r)
		}))
		hub := githubtest.New()
		originalReleases := projectReleases
		projectReleases = hub
		t.Cleanup(func() { projectReleases = originalReleases })
		answers(t)

		app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", HTTPS: "app.example.com"}}}
		options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
		local := upgradeOptions{local: true}
		// What make image built, in output/ at the module root.
		write(filepath.Join(dir, "go.mod"), []byte("module demo\n"))
		testutil.NoError(t, os.MkdirAll(filepath.Join(dir, "output"), 0700))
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
		testutil.NoError(t, runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()}))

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
		testutil.NoError(t, runUpgrade(dir, app, options, local))
		expect("a local build", bzImage("second"), []byte("\x1f\x8bsecond"), 1)
		status, err := readHostStatus(app, "test", options)
		if err != nil || status.Updates == nil || !strings.HasPrefix(status.Updates.Build, "local-") || status.Updates.Running != "" {
			t.Fatalf("status after a local build: %+v, %v", status.Updates, err)
		}
		// The same pair again changes nothing.
		testutil.NoError(t, runUpgrade(dir, app, options, local))
		expect("the same build again", bzImage("second"), []byte("\x1f\x8bsecond"), 1)

		// --initramfs sends another boot file with the kernel make image built.
		next := filepath.Join(dir, "initramfs-other.cpio.gz")
		write(next, []byte("\x1f\x8bthird"))
		testutil.NoError(t, runUpgrade(dir, app, options, upgradeOptions{local: true, initramfs: next}))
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
			testutil.NoError(t, err)
			hub.Releases[version.Tag()] = map[string][]byte{systemrelease.ManifestFile: manifest, systemrelease.Kernel: kernel, systemrelease.Initramfs: initramfs}
		}
		publish("2026.12.4")
		testutil.NoError(t, runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"}))
		expect("a release", bzImage("release 2026.12.4"), []byte("\x1f\x8brelease 2026.12.4"), 4)
		status, err = readHostStatus(app, "test", options)
		if err != nil || status.Updates.Running != "2026.12.4" || status.Updates.Build != "" {
			t.Fatalf("status after a release: %+v, %v", status.Updates, err)
		}
		// The node runs it, so sending it again changes nothing.
		testutil.NoError(t, runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"}))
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
			testutil.NoError(t, err)
			hub.Releases[github.ChannelsRelease] = map[string][]byte{release.Testing + ".json": data}
		}
		err = runUpgrade(dir, app, options, upgradeOptions{})
		if err == nil || !strings.Contains(err.Error(), "no release is published") {
			t.Fatalf("a channel with no file: %v", err)
		}
		point(1, "2026.12.5")
		testutil.NoError(t, runUpgrade(dir, app, options, upgradeOptions{}))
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
		// All of this is spent waiting, so it is only long enough for a busy
		// machine to take the pair and restart.
		options.Timeout = time.Second
		err = runUpgrade(dir, app, options, local)
		if err == nil || !strings.Contains(err.Error(), "did not come back") || restarts.Load() != 6 {
			t.Fatalf("a node that did not come back: %v, %d restarts", err, restarts.Load())
		}
		broken.Store(false)

		// A GoHost with no update client is too old for this ghost, and is sent
		// nothing. The last restart may still be under way, so it ends first.
		options.Timeout = 10 * time.Second
		power.Lock()
		old.Store(true)
		power.Unlock()
		boot()
		err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
		if !errors.Is(err, nodeclient.ErrOldImage) {
			t.Fatalf("an old GoHost: %v", err)
		}
	})
	// TestUpgradeNeedsReleaseKey refuses an upgrade before it reaches any host
	// when the key list does not let the deploy key sign releases.
	t.Run("needs a release key", func(t *testing.T) {
		dir := t.TempDir()
		secrets := filepath.Join(dir, "credentials")
		_, private := testkeys.DeployKey(t, secrets)
		kernel := filepath.Join(dir, "bzImage")
		testutil.NoError(t, os.WriteFile(kernel, bzImage("second"), 0600))
		initramfs := filepath.Join(dir, "initramfs-node.cpio.gz")
		testutil.NoError(t, os.WriteFile(initramfs, []byte("\x1f\x8bsecond"), 0600))
		var dials atomic.Int32
		originalDial := nodeclient.Dial
		nodeclient.Dial = func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("no network in this test")
		}
		t.Cleanup(func() { nodeclient.Dial = originalDial })
		app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", HTTPS: "app.example.com"}}}
		options := hosts.Options{Timeout: time.Second, JSON: true}

		// Without a key list the node trusts its image's key, so ghost goes on
		// to the host.
		err := keylist.CheckReleaseKey(secrets)
		if err != nil {
			t.Fatalf("no key list: %v", err)
		}

		root, err := keys.GenerateHybridKey()
		testutil.NoError(t, err)
		deploy := keys.Ed25519Signer(private).Public()
		writeList := func(version uint64, entry keys.Entry) {
			t.Helper()
			list := keys.List{Name: keylist.Name, Version: version, Keys: []keys.Entry{
				{Key: root.Public(), Scopes: []string{keys.ScopeRoot}}, entry,
			}}
			envelope, err := keys.SignList(list, root)
			testutil.NoError(t, err)
			testutil.NoError(t, keylist.Write(secrets, envelope, true))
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
	})
}

// bzImage returns a file that passes for a kernel, with content.
func bzImage(content string) []byte {
	data := make([]byte, 0x400)
	data[0x1fe], data[0x1ff] = 0x55, 0xaa
	copy(data[0x202:], "HdrS")
	return append(data, content...)
}
