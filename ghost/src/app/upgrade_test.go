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

	hostapi "github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestUpgrade sends a boot file to an enrolled node behind the deploy API.
// The node's restart is a new deploy API over the same store, as a boot is.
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
	keyring := bakedKeyring(t, giveKeyList(t, filepath.Dir(credentials)))
	bootFile := filepath.Join(store, "boot", "initramfs.cpio.gz")
	write(bootFile, []byte("\x1f\x8bfirst"))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

	// boot serves a deploy API as a node that has just started does: it
	// reads its settings and its boot file from the disk.
	var live atomic.Pointer[http.Handler]
	var restarts atomic.Int32
	// broken makes the node answer nothing after its next restart.
	var broken atomic.Bool
	// badTry makes the next new file fail to boot, so the node falls back.
	var badTry atomic.Bool
	grubEnv := filepath.Join(store, "boot", "grub", "grubenv")
	var boot func(gohost string)
	boot = func(gohost string) {
		started := time.Now()
		// GRUB boots a new file once, clearing try first.
		try := ""
		env, err := os.ReadFile(grubEnv)
		if err == nil {
			for _, component := range []string{"gohost", "kernel"} {
				if bytes.Contains(env, []byte("try="+component+"\n")) {
					try = component
				}
			}
			write(grubEnv, []byte("cleared"))
		}
		if badTry.Swap(false) {
			try = ""
		}
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: gohost,
			Configure: func(settings.Node) error { return nil }, Uptime: func() time.Duration { return time.Since(started) }}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		api.Initramfs, err = hostapi.BootedSystem(store, try)
		if err != nil {
			t.Error(err)
		}
		// A node's first GoHost here does not report its kernel.
		if gohost != "first gohost" {
			api.Kernel, err = hostapi.BootedKernel(store, try)
			if err != nil {
				t.Error(err)
			}
		}
		api.Restart = func() {
			restarts.Add(1)
			boot("second gohost")
		}
		handler := api.Handler()
		if try != "" {
			err = api.ConfirmTry(try)
			if err != nil {
				t.Error(err)
			}
		}
		live.Store(&handler)
	}
	boot("first gohost")
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken.Load() && restarts.Load() == 7 {
			http.Error(w, `{"error":"starting"}`, http.StatusServiceUnavailable)
			return
		}
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial, originalPoll := dialHost, upgradePoll
	dialHost, upgradePoll = pipes.dial, time.Millisecond
	t.Cleanup(func() { dialHost, upgradePoll = originalDial, originalPoll })

	config := appConfig{Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{"test": {Address: "127.0.0.1:44678"}}}
	options := deployOptions{timeout: 10 * time.Second, asJSON: true}
	answers(t)
	next := filepath.Join(dir, "initramfs-node.cpio.gz")
	write(next, []byte("\x1f\x8bsecond"))

	// A node with no settings is enrolled first.
	err = upgrade(dir, config, options, "gohost", next, "")
	if err == nil || restarts.Load() != 0 {
		t.Fatalf("upgraded a node that is not enrolled: %v", err)
	}
	err = enrol(dir, config, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		config    appConfig
		component string
		file      string
	}{
		"another component": {config, "grub", next},
		"no component":      {config, "", next},
		"a missing file":    {config, "gohost", filepath.Join(dir, "missing")},
		"a service's folder": {appConfig{Name: "agent", Kind: kindService, DefaultHost: "test", Secrets: "credentials",
			Hosts: config.Hosts}, "gohost", next},
	} {
		err = upgrade(dir, test.config, options, test.component, test.file, "")
		if err == nil {
			t.Errorf("%s: upgraded", name)
		}
	}
	// What is not a boot file is refused by the node.
	wrong := filepath.Join(dir, "app")
	write(wrong, []byte("an app"))
	err = upgrade(dir, config, options, "gohost", wrong, "")
	if err == nil || !strings.Contains(err.Error(), "gzip") {
		t.Errorf("sent an app as a boot file: %v", err)
	}
	stored, err := os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bfirst")) || restarts.Load() != 0 {
		t.Fatalf("a refused upgrade changed the node: %q, %v, %d restarts", stored, err, restarts.Load())
	}

	// Before GoHost reports the kernel it booted, it cannot replace it.
	kernelFile := filepath.Join(store, "boot", "bzImage")
	firstKernel := bzImage("first")
	write(kernelFile, firstKernel)
	nextKernel := filepath.Join(dir, "bzImage")
	write(nextKernel, bzImage("second"))
	err = upgrade(dir, config, options, "kernel", nextKernel, "")
	if !errors.Is(err, errNoKernelUpgrade) || restarts.Load() != 0 {
		t.Fatalf("replaced the kernel on a node that does not report it: %v", err)
	}

	err = upgrade(dir, config, options, "gohost", next, "")
	if err != nil {
		t.Fatal(err)
	}
	stored, err = os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bsecond")) || restarts.Load() != 1 {
		t.Fatalf("after the upgrade the node has %q, %v, %d restarts", stored, err, restarts.Load())
	}
	// The same file again changes nothing.
	err = upgrade(dir, config, options, "gohost", next, "")
	if err != nil || restarts.Load() != 1 {
		t.Fatalf("a second upgrade to the same file: %v, %d restarts", err, restarts.Load())
	}

	// The kernel is replaced the same way, and leaves the boot file alone.
	err = upgrade(dir, config, options, "kernel", next, "")
	if err == nil || !strings.Contains(err.Error(), "bzImage") || restarts.Load() != 1 {
		t.Fatalf("sent an initramfs as the kernel: %v, %d restarts", err, restarts.Load())
	}
	err = upgrade(dir, config, options, "kernel", nextKernel, "")
	if err != nil {
		t.Fatal(err)
	}
	stored, err = os.ReadFile(kernelFile)
	if err != nil || !bytes.Equal(stored, bzImage("second")) || restarts.Load() != 2 {
		t.Fatalf("after the kernel upgrade the node has %v, %d restarts", err, restarts.Load())
	}
	stored, err = os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bsecond")) {
		t.Fatalf("a kernel upgrade changed the boot file: %q, %v", stored, err)
	}
	err = upgrade(dir, config, options, "kernel", nextKernel, "")
	if err != nil || restarts.Load() != 2 {
		t.Fatalf("a second upgrade to the same kernel: %v, %d restarts", err, restarts.Load())
	}

	// With no part named, ghost upgrade sends the boot file and then the
	// kernel that make image built, each with its own restart.
	_, err = os.Stat(filepath.Join(dir, "go.mod"))
	if !os.IsNotExist(err) {
		t.Fatalf("the test folder already has a go.mod: %v", err)
	}
	write(filepath.Join(dir, "go.mod"), []byte("module demo\n"))
	err = os.MkdirAll(filepath.Join(dir, "output"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "output", "initramfs-node.cpio.gz"), []byte("\x1f\x8bboth"))
	write(filepath.Join(dir, "output", "bzImage"), bzImage("both"))
	err = upgrade(dir, config, options, "", "", "")
	if err != nil || restarts.Load() != 4 {
		t.Fatalf("upgrading both: %v, %d restarts", err, restarts.Load())
	}
	stored, err = os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bboth")) {
		t.Fatalf("after upgrading both the node has boot file %q, %v", stored, err)
	}
	stored, err = os.ReadFile(kernelFile)
	if err != nil || !bytes.Equal(stored, bzImage("both")) {
		t.Fatalf("after upgrading both the node has kernel %v", err)
	}
	// Both again changes nothing.
	err = upgrade(dir, config, options, "", "", "")
	if err != nil || restarts.Load() != 4 {
		t.Fatalf("upgrading both again: %v, %d restarts", err, restarts.Load())
	}
	// A boot file that does not boot stops the upgrade before the kernel.
	badTry.Store(true)
	write(filepath.Join(dir, "output", "initramfs-node.cpio.gz"), []byte("\x1f\x8bbad"))
	write(filepath.Join(dir, "output", "bzImage"), bzImage("not sent"))
	err = upgrade(dir, config, options, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "boot file") || !strings.Contains(err.Error(), "fell back") || restarts.Load() != 5 {
		t.Fatalf("upgrading both with a boot file that did not boot: %v, %d restarts", err, restarts.Load())
	}
	stored, err = os.ReadFile(kernelFile)
	if err != nil || !bytes.Equal(stored, bzImage("both")) {
		t.Fatalf("the kernel was sent after the boot file failed: %v", err)
	}
	// A missing file stops the upgrade before any host is asked.
	err = os.Remove(filepath.Join(dir, "output", "bzImage"))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "output", "initramfs-node.cpio.gz"), []byte("\x1f\x8bunsent"))
	err = upgrade(dir, config, options, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "kernel") || restarts.Load() != 5 {
		t.Fatalf("upgrading both with no kernel: %v, %d restarts", err, restarts.Load())
	}
	stored, err = os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bboth")) {
		t.Fatalf("a boot file was sent with no kernel to follow it: %q, %v", stored, err)
	}

	// A new file that does not boot leaves the node on the one it had, and
	// ghost says so as soon as the node is back.
	badTry.Store(true)
	write(next, []byte("\x1f\x8bthird"))
	err = upgrade(dir, config, options, "gohost", next, "")
	if err == nil || !strings.Contains(err.Error(), "fell back") || restarts.Load() != 6 {
		t.Fatalf("a new file that did not boot: %v, %d restarts", err, restarts.Load())
	}
	stored, err = os.ReadFile(bootFile)
	if err != nil || !bytes.Equal(stored, []byte("\x1f\x8bboth")) {
		t.Fatalf("after falling back the node has %q, %v", stored, err)
	}

	// A node that takes the file and never answers again is a failure.
	broken.Store(true)
	write(next, []byte("\x1f\x8bthird"))
	// Long enough for the node's pause before it restarts.
	options.timeout = time.Second
	err = upgrade(dir, config, options, "gohost", next, "")
	if err == nil || !strings.Contains(err.Error(), "did not come back") || restarts.Load() != 7 {
		t.Fatalf("a node that did not come back: %v, %d restarts", err, restarts.Load())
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
	if got := kernelName("7.3.7", "903af9ff638e"); got != "Linux 7.3.7, 903af9ff638e" {
		t.Errorf("with a release: %q", got)
	}
	if got := kernelName("", "903af9ff638e"); got != "903af9ff638e" {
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
	_, err = builtFile(app, systemComponents["gohost"].built)
	if err == nil {
		t.Error("found a boot file with no go.mod above the app")
	}
	err = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	path, err := builtFile(app, systemComponents["gohost"].built)
	if err != nil || path != filepath.Join(root, "output", "initramfs-node.cpio.gz") {
		t.Fatalf("boot file: %s, %v", path, err)
	}
	path, err = builtFile(app, systemComponents["kernel"].built)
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
	next := filepath.Join(dir, "initramfs-node.cpio.gz")
	err = os.WriteFile(next, []byte("\x1f\x8bsecond"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	originalDial := dialHost
	dialHost = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no network in this test")
	}
	t.Cleanup(func() { dialHost = originalDial })
	config := appConfig{Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{"test": {Address: "127.0.0.1:44678"}}}
	options := deployOptions{timeout: time.Second, asJSON: true}

	// Without a key list the node trusts its image's key, so ghost goes on
	// to the host.
	err = checkReleaseKey(secrets)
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
		list := keys.List{Name: operatorList, Version: version, Keys: []keys.Entry{
			{Key: root.Public(), Scopes: []string{keys.ScopeRoot}}, entry,
		}}
		envelope, err := keys.SignList(list, root)
		if err != nil {
			t.Fatal(err)
		}
		err = writeKeyList(secrets, envelope, true)
		if err != nil {
			t.Fatal(err)
		}
	}

	writeList(1, keys.Entry{Key: deploy, Scopes: keys.DeployScopes})
	err = checkReleaseKey(secrets)
	if err != nil {
		t.Fatalf("a deploy key with the release scope: %v", err)
	}

	for name, entry := range map[string]keys.Entry{
		"no release scope": {Key: deploy, Scopes: []string{keys.ScopeDeploy}, Apps: []string{"demo"}},
		"expired":          {Key: deploy, Scopes: keys.DeployScopes, Expires: time.Now().Add(-time.Hour)},
	} {
		writeList(2, entry)
		err = upgrade(dir, config, options, "gohost", next, "")
		if err == nil || !strings.Contains(err.Error(), "sign releases") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("reached a host with a key that may not sign releases")
	}
}
