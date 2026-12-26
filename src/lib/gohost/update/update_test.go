package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

const base = "https://feed.example.com/releases"

// feed serves files by URL, as a fake http.RoundTripper, and 404 for the
// rest.
type feed map[string][]byte

func (f feed) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := f[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// project signs releases and channel files with a key in the node's list.
type project struct {
	t       *testing.T
	signer  keys.Signer
	keyring *keys.Keyring
	feed    feed
}

func newProject(t *testing.T) *project {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := keys.Ed25519Signer(private)
	list := keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Scopes: []string{keys.ScopeRoot}},
		{Key: signer.Public(), Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := keys.NewKeyring(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keyring.Install(keys.OperatorScopes, []keys.PublicKey{root.Public()}, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return &project{t: t, signer: signer, keyring: keyring, feed: feed{}}
}

func version(t *testing.T, text string) release.Version {
	t.Helper()
	v, err := release.ParseVersion(text)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// files are a release's kernel and initramfs.
func files(text string) (kernel, initramfs []byte) {
	return []byte("kernel " + text), []byte("initramfs " + text)
}

// publish puts a release's files and manifest in the feed, signed by
// signer, and returns the manifest.
func (p *project) publish(text string, signer keys.Signer) []byte {
	p.t.Helper()
	v := version(p.t, text)
	kernel, initramfs := files(text)
	manifest := release.Manifest{Version: v, Ghost: "v0.1.0", Files: []release.File{
		{Name: KernelFile, SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
		{Name: InitramfsFile, SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
	}}
	data, err := release.SignManifest(manifest, signer)
	if err != nil {
		p.t.Fatal(err)
	}
	prefix := base + "/" + v.Tag() + "/"
	p.feed[prefix+manifestFile] = data
	p.feed[prefix+KernelFile] = kernel
	p.feed[prefix+InitramfsFile] = initramfs
	return data
}

// point makes the channel file name a published release.
func (p *project) point(channel string, revision uint64, text string, signer keys.Signer) {
	p.t.Helper()
	v := version(p.t, text)
	manifest := p.feed[base+"/"+v.Tag()+"/"+manifestFile]
	data, err := release.SignChannel(release.Channel{Channel: channel, Revision: revision, Version: v, Manifest: release.HashFile(manifest)}, signer)
	if err != nil {
		p.t.Fatal(err)
	}
	p.feed[base+"/channels/"+channel+".json"] = data
}

// node is a node's client, whose Try records what it was asked to boot.
type node struct {
	*Client
	tried [][]byte
	now   time.Time
}

// tuesday is 1 December 2026, a Tuesday, at midday UTC.
var tuesday = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func newNode(t *testing.T, p *project, dir string, booted Booted) *node {
	t.Helper()
	n := &node{now: tuesday}
	n.Client = &Client{
		Dir:     dir,
		HTTP:    &http.Client{Transport: p.feed},
		Keyring: p.keyring,
		Settings: func() settings.Node {
			return settings.Node{App: "demo", Name: "demo-1", UpdateURLs: []string{base}, UpdateWindow: "wed 03:00"}
		},
		Booted: booted,
		Try: func(kernel, initramfs []byte) error {
			n.tried = append(n.tried, kernel, initramfs)
			return nil
		},
		Now: func() time.Time { return n.now },
	}
	err := n.Open(false)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *node) staged() string {
	status := n.Status()
	if status.Staged == nil {
		return ""
	}
	return status.Staged.String()
}

// boot is the node restarting into what it was last asked to try, kept or
// fallen back from, with a new client reading the state from the disk.
func (n *node) boot(t *testing.T, p *project, kept bool) *node {
	t.Helper()
	booted := n.Booted
	if kept && len(n.tried) == 2 {
		booted = Booted{Kernel: release.HashFile(n.tried[0]), Initramfs: release.HashFile(n.tried[1])}
	}
	next := &node{now: n.now}
	next.Client = &Client{Dir: n.Dir, HTTP: n.HTTP, Keyring: n.Keyring, Settings: n.Settings, Booted: booted,
		Try: func(kernel, initramfs []byte) error {
			next.tried = append(next.tried, kernel, initramfs)
			return nil
		},
		Now: func() time.Time { return next.now }}
	err := next.Open(kept)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

var imageBoot = Booted{Kernel: release.HashFile([]byte("image kernel")), Initramfs: release.HashFile([]byte("image initramfs"))}

// TestUpgrade stages the release the channel names, installs it only in the
// window, and runs it after the restart.
func TestUpgrade(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	ctx := context.Background()

	// Outside the window it stages the release and waits.
	n.Tick(ctx)
	if n.staged() != "2026.12.2" || len(n.tried) != 0 {
		t.Fatalf("staged %q, tried %d files", n.staged(), len(n.tried))
	}
	if n.Status().Running != nil {
		t.Fatal("a node on an image's files runs a release")
	}

	// In the window it boots the staged files.
	n.now = time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC)
	n.Tick(ctx)
	kernel, initramfs := files("2026.12.2")
	if len(n.tried) != 2 || !bytes.Equal(n.tried[0], kernel) || !bytes.Equal(n.tried[1], initramfs) {
		t.Fatalf("tried %q", n.tried)
	}

	// After the restart it runs the release, and stages nothing more.
	n = n.boot(t, p, true)
	running := n.Status().Running
	if running == nil || running.String() != "2026.12.2" || n.staged() != "" {
		t.Fatalf("running %v, staged %q", running, n.staged())
	}
	err := n.Check(ctx, n.Settings())
	if err != nil || n.staged() != "" {
		t.Fatalf("restaged the running release: %v", err)
	}

	// A newer release is staged in turn.
	p.publish("2026.12.3", p.signer)
	p.point("stable", 2, "2026.12.3", p.signer)
	err = n.Check(ctx, n.Settings())
	if err != nil || n.staged() != "2026.12.3" {
		t.Fatalf("staged %q: %v", n.staged(), err)
	}
}

// TestWindowChecks runs the timer across two windows. Only boot and the
// ten minutes before each opening should cause a channel request.
func TestWindowChecks(t *testing.T) {
	for _, window := range []string{"daily 07:00", "wed 03:00", "daily 00:00"} {
		t.Run(window, func(t *testing.T) {
			p := newProject(t)
			p.publish("2026.12.2", p.signer)
			p.point("stable", 1, "2026.12.2", p.signer)
			booted := imageBoot
			booted.Release = version(t, "2026.12.2")
			n := newNode(t, p, t.TempDir(), booted)
			config := n.Settings()
			config.UpdateWindow = window
			n.Settings = func() settings.Node { return config }
			synctest.Test(t, func(t *testing.T) {
				// Start outside the window, off the five-minute clock.
				time.Sleep(12*time.Hour + 37*time.Second)
				n.Now = time.Now
				boot := time.Now()
				first := config.Window().Next(boot)
				second := config.Window().Next(first.Add(3 * time.Hour))
				var checks []time.Time
				n.HTTP.Transport = during{p.feed, func(*http.Request) {
					checks = append(checks, time.Now())
				}}
				ctx, cancel := context.WithDeadline(t.Context(), second.Add(3*time.Hour))
				defer cancel()
				n.Run(ctx)
				want := []time.Time{boot.Add(FirstCheck), first.Add(-10 * time.Minute), second.Add(-10 * time.Minute)}
				if len(checks) != len(want) {
					t.Fatalf("checks %v, want %v", checks, want)
				}
				for i := range want {
					if !checks[i].Equal(want[i]) {
						t.Errorf("check %d at %s, want %s", i, checks[i], want[i])
					}
				}
			})
		})
	}
}

func TestNewerReleaseBeforeWindow(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	n.Tick(t.Context())
	if n.staged() != "2026.12.2" {
		t.Fatal("did not stage the release at boot")
	}
	p.publish("2026.12.3", p.signer)
	p.point("stable", 2, "2026.12.3", p.signer)
	opens := n.Settings().Window().Next(n.now)
	n.now = opens.Add(-10 * time.Minute)
	n.Tick(t.Context())
	if n.staged() != "2026.12.3" || len(n.tried) != 0 {
		t.Fatalf("before opening: staged %q, tried %q", n.staged(), n.tried)
	}
	n.now = opens
	n.Tick(t.Context())
	kernel, _ := files("2026.12.3")
	if len(n.tried) != 2 || !bytes.Equal(n.tried[0], kernel) {
		t.Fatalf("at opening: tried %q", n.tried)
	}
}

func TestRetryInWindow(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	opens := n.Settings().Window().Next(n.now)
	url := base + "/r2026.12.2/" + KernelFile
	kernel := p.feed[url]
	delete(p.feed, url)
	n.now = opens.Add(-10 * time.Minute)
	n.Tick(t.Context())
	n.now = opens
	n.Tick(t.Context())
	if !n.Status().LastCheck.Equal(opens) || len(n.tried) != 0 {
		t.Fatalf("did not retry the missing kernel at opening: %+v", n.Status())
	}
	p.feed[url] = kernel
	n.now = opens.Add(5 * time.Minute)
	n.Tick(t.Context())
	if len(n.tried) != 2 || !bytes.Equal(n.tried[0], kernel) {
		t.Fatalf("after retry: tried %q", n.tried)
	}
}

func TestRetriesStopAtClosing(t *testing.T) {
	p := newProject(t) // No channel file.
	n := newNode(t, p, t.TempDir(), imageBoot)
	opens := n.Settings().Window().Next(n.now)
	last := opens.Add(115 * time.Minute)
	n.now = last
	n.Tick(t.Context())
	for _, offset := range []time.Duration{2 * time.Hour, 24 * time.Hour, 48 * time.Hour} {
		n.now = opens.Add(offset)
		n.Tick(t.Context())
		if !n.Status().LastCheck.Equal(last) {
			t.Fatalf("retried after closing at %s", n.now)
		}
	}
	n.now = opens.AddDate(0, 0, 7).Add(-10 * time.Minute)
	n.Tick(t.Context())
	if !n.Status().LastCheck.Equal(n.now) {
		t.Fatal("missed the next weekly check")
	}
}

func TestDownloadPastWindow(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	opens := n.Settings().Window().Next(n.now)
	n.now = opens.Add(119 * time.Minute)
	n.HTTP.Transport = during{p.feed, func(*http.Request) {
		n.now = opens.Add(2 * time.Hour)
	}}
	n.Tick(t.Context())
	if len(n.tried) != 0 || n.staged() != "2026.12.2" {
		t.Fatalf("after closing: staged %q, tried %q", n.staged(), n.tried)
	}
}

// TestRefusals takes nothing it cannot check.
func TestRefusals(t *testing.T) {
	p := newProject(t)
	ctx := context.Background()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stranger := keys.Ed25519Signer(private)

	// A channel file signed by a key outside the node's lists.
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", stranger)
	n := newNode(t, p, t.TempDir(), imageBoot)
	if n.Check(ctx, n.Settings()) == nil || n.staged() != "" {
		t.Fatal("took a channel file signed by a stranger")
	}

	// A manifest signed by a stranger, though the channel file is good.
	p.publish("2026.12.2", stranger)
	p.point("stable", 1, "2026.12.2", p.signer)
	if n.Check(ctx, n.Settings()) == nil || n.staged() != "" {
		t.Fatal("took a manifest signed by a stranger")
	}

	// A file that does not match the manifest, and then a missing one: the
	// node tries again and stages the release once it is whole.
	p.publish("2026.12.2", p.signer)
	p.point("stable", 2, "2026.12.2", p.signer)
	tag := base + "/r2026.12.2/"
	good := p.feed[tag+KernelFile]
	p.feed[tag+KernelFile] = []byte("kernel 2026.12.X")
	if n.Check(ctx, n.Settings()) == nil || n.staged() != "" {
		t.Fatal("staged a kernel that does not match the manifest")
	}
	delete(p.feed, tag+KernelFile)
	if n.Check(ctx, n.Settings()) == nil || n.staged() != "" {
		t.Fatal("staged a release with a missing kernel")
	}
	p.feed[tag+KernelFile] = good
	if n.Check(ctx, n.Settings()) != nil || n.staged() != "2026.12.2" {
		t.Fatal("did not stage the release once it was whole")
	}

	// A replayed channel file, with a lower revision than the node took.
	p.publish("2026.12.1", p.signer)
	p.point("stable", 1, "2026.12.1", p.signer)
	if n.Check(ctx, n.Settings()) == nil || n.staged() != "2026.12.2" {
		t.Fatal("took a replayed channel file")
	}

	// The replay also prevents installing the staged release in the window.
	n.now = time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC)
	n.Tick(ctx)
	if len(n.tried) != 0 || n.staged() != "2026.12.2" {
		t.Fatal("installed or discarded a staged release on a replay")
	}

	// Even after the channel recovers, a file changed on disk is not booted.
	p.point("stable", 2, "2026.12.2", p.signer)
	write(t, filepath.Join(n.Dir, stagedDir, InitramfsFile), "something else")
	n.now = n.now.Add(5 * time.Minute)
	n.Tick(ctx)
	if len(n.tried) != 0 || n.staged() != "" {
		t.Fatalf("booted a staged file that changed: tried %d", len(n.tried))
	}
}

// TestPullBack discards a staged release the channel no longer names.
func TestPullBack(t *testing.T) {
	p := newProject(t)
	ctx := context.Background()
	p.publish("2026.12.2", p.signer)
	p.publish("2026.12.3", p.signer)
	p.point("stable", 1, "2026.12.3", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	if n.Check(ctx, n.Settings()) != nil || n.staged() != "2026.12.3" {
		t.Fatal("did not stage 2026.12.3")
	}
	p.point("stable", 2, "2026.12.2", p.signer)
	if n.Check(ctx, n.Settings()) != nil || n.staged() != "2026.12.2" {
		t.Fatalf("staged %q after the pull back", n.staged())
	}
	if _, err := os.Stat(filepath.Join(n.Dir, stagedDir, KernelFile)); err != nil {
		t.Fatal(err)
	}
}

// TestFallBack does not try a release again once the node fell back from it.
func TestFallBack(t *testing.T) {
	p := newProject(t)
	ctx := context.Background()
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	n.now = time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC)
	n.Tick(ctx)
	if len(n.tried) != 2 {
		t.Fatal("did not try the release")
	}
	n = n.boot(t, p, false)
	status := n.Status()
	if status.Failed == nil || status.Failed.String() != "2026.12.2" || status.Running != nil || status.Staged != nil {
		t.Fatalf("after falling back: %+v", status)
	}
	if n.Check(ctx, n.Settings()) != nil || n.staged() != "" {
		t.Fatal("staged the release it fell back from")
	}
	p.publish("2026.12.3", p.signer)
	p.point("stable", 2, "2026.12.3", p.signer)
	if n.Check(ctx, n.Settings()) != nil || n.staged() != "2026.12.3" {
		t.Fatal("did not stage a newer release")
	}
}

// TestNone checks nothing on a node that follows no channel.
func TestNone(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	n.Settings = func() settings.Node {
		return settings.Node{App: "demo", UpdateChannel: settings.ChannelNone, UpdateURLs: []string{base}}
	}
	n.Tick(context.Background())
	if n.Status().LastCheck != (time.Time{}) {
		t.Fatal("checked with updates off")
	}
}

// TestPush takes a release ghost upgrade sends only if it is newer and
// whole.
func TestPush(t *testing.T) {
	p := newProject(t)
	n := newNode(t, p, t.TempDir(), imageBoot)
	manifest := p.publish("2026.12.2", p.signer)
	kernel, initramfs := files("2026.12.2")
	_, err := n.Push(manifest, kernel, []byte("initramfs 2026.12.X"))
	if err == nil {
		t.Fatal("took an initramfs that does not match the manifest")
	}
	name, err := n.Push(manifest, kernel, initramfs)
	if err != nil || name != "release 2026.12.2" {
		t.Fatalf("push: %s %v", name, err)
	}
	if trying := n.state.Trying; trying == nil || trying.Kernel != release.HashFile(kernel) || trying.Initramfs != release.HashFile(initramfs) {
		t.Fatalf("recorded boot files: %+v", trying)
	}
	n.tried = [][]byte{kernel, initramfs}
	n = n.boot(t, p, true)
	if running := n.Status().Running; running == nil || running.String() != "2026.12.2" {
		t.Fatal("does not run the pushed release")
	}
	_, err = n.Push(manifest, kernel, initramfs)
	if err == nil {
		t.Fatal("took the release it runs")
	}
	older := p.publish("2026.12.1", p.signer)
	kernel, initramfs = files("2026.12.1")
	_, err = n.Push(older, kernel, initramfs)
	if err == nil {
		t.Fatal("took an older release")
	}
}

// localBuild signs a manifest for a local build of kernel and initramfs.
func (p *project) localBuild(build string, kernel, initramfs []byte) []byte {
	p.t.Helper()
	data, err := release.SignManifest(release.Manifest{Build: build, Ghost: "v0.1.0", Files: []release.File{
		{Name: KernelFile, SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
		{Name: InitramfsFile, SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
	}}, p.signer)
	if err != nil {
		p.t.Fatal(err)
	}
	return data
}

// TestPushLocalBuild takes a local build whatever release the node runs, and
// then any release, from ghost upgrade or the channel, in its place. A build
// that does not boot is not remembered as failed.
func TestPushLocalBuild(t *testing.T) {
	p := newProject(t)
	n := newNode(t, p, t.TempDir(), imageBoot)
	manifest := p.publish("2026.12.2", p.signer)
	kernel, initramfs := files("2026.12.2")
	_, err := n.Push(manifest, kernel, initramfs)
	if err != nil {
		t.Fatal(err)
	}
	n.tried = [][]byte{kernel, initramfs}
	n = n.boot(t, p, true)

	// A local build replaces the release, though it has no version.
	kernel, initramfs = []byte("kernel local"), []byte("initramfs local")
	build := p.localBuild("local-1", kernel, initramfs)
	_, err = n.Push(build, kernel, []byte("initramfs other"))
	if err == nil {
		t.Fatal("took an initramfs that does not match the build's manifest")
	}
	name, err := n.Push(build, kernel, initramfs)
	if err != nil || name != "build local-1" {
		t.Fatalf("push a build: %s %v", name, err)
	}
	n.tried = [][]byte{kernel, initramfs}
	n = n.boot(t, p, true)
	status := n.Status()
	if status.Running != nil || status.Build != "local-1" {
		t.Fatalf("after the build: %+v", status)
	}
	// The same build again is taken: a local build is never refused as old.
	_, err = n.Push(build, kernel, initramfs)
	if err != nil {
		t.Fatalf("the same build again: %v", err)
	}
	n.state.Trying = nil

	// One that does not boot leaves the node on the build it had, and no
	// release marked as failed.
	kernel, initramfs = []byte("kernel bad"), []byte("initramfs bad")
	_, err = n.Push(p.localBuild("local-2", kernel, initramfs), kernel, initramfs)
	if err != nil {
		t.Fatal(err)
	}
	n = n.boot(t, p, false)
	status = n.Status()
	if status.Build != "local-1" || status.Failed != nil {
		t.Fatalf("after a build that did not boot: %+v", status)
	}

	// Any release replaces a build, even the one the node ran before it.
	kernel, initramfs = files("2026.12.2")
	_, err = n.Push(manifest, kernel, initramfs)
	if err != nil {
		t.Fatalf("a release in place of a build: %v", err)
	}
	n.tried = [][]byte{kernel, initramfs}
	n = n.boot(t, p, true)
	status = n.Status()
	if status.Running == nil || status.Running.String() != "2026.12.2" || status.Build != "" {
		t.Fatalf("after the release: %+v", status)
	}
}

// TestTryFails leaves nothing being tried when the node does not restart.
func TestTryFails(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	n.Try = func([]byte, []byte) error { return errors.New("busy") }
	n.now = time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC)
	n.Tick(context.Background())
	n = n.boot(t, p, false)
	if n.Status().Failed != nil || n.staged() != "2026.12.2" {
		t.Fatalf("a refused try counted as a fall back: %+v", n.Status())
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	err := os.WriteFile(path, []byte(text), 0600)
	if err != nil {
		t.Fatal(err)
	}
}

// during is a RoundTripper that calls a function before each request.
type during struct {
	next   http.RoundTripper
	before func(*http.Request)
}

func (d during) RoundTrip(r *http.Request) (*http.Response, error) {
	d.before(r)
	return d.next.RoundTrip(r)
}

// TestCheckTimes checks that a check is recorded only when it ends, so that
// one under way does not look failed, and that a check that got a channel
// file it could take is a success at the time it started.
func TestCheckTimes(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.2", p.signer)
	p.point("stable", 1, "2026.12.2", p.signer)
	n := newNode(t, p, t.TempDir(), imageBoot)
	var midway []Status
	n.HTTP = &http.Client{Transport: during{p.feed, func(r *http.Request) {
		n.now = n.now.Add(time.Second)
		midway = append(midway, n.Status())
	}}}
	started := n.now
	err := n.Check(context.Background(), n.Settings())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range midway {
		if !s.LastCheck.IsZero() {
			t.Fatalf("a check under way was recorded: %+v", s)
		}
	}
	s := n.Status()
	if !s.LastCheck.Equal(started) || !s.LastSuccess.Equal(started) {
		t.Fatalf("a check that began at %s: %+v", started, s)
	}

	// A check that gets no channel file is recorded as failed.
	delete(p.feed, base+"/channels/stable.json")
	err = n.Check(context.Background(), n.Settings())
	s = n.Status()
	if err == nil || !s.LastSuccess.Before(s.LastCheck) {
		t.Fatalf("a failed check: %+v: %v", s, err)
	}
}

// TestBootedRelease names the release or build the state says the node
// boots, or the one it tried when GRUB tried one, for the node's apps.
func TestBootedRelease(t *testing.T) {
	dir := t.TempDir()
	if got := BootedRelease(dir, false); got != "" {
		t.Fatalf("with no state, BootedRelease = %q, want none", got)
	}
	installed := Installed{Version: version(t, "2026.12.6"), Kernel: "k1", Initramfs: "i1"}
	trying := Installed{Build: "local-1", Kernel: "k2", Initramfs: "i2"}
	err := saveState(dir, State{Installed: &installed, Trying: &trying})
	if err != nil {
		t.Fatal(err)
	}
	if got := BootedRelease(dir, false); got != "2026.12.6" {
		t.Errorf("BootedRelease = %q, want 2026.12.6", got)
	}
	if got := BootedRelease(dir, true); got != "build local-1" {
		t.Errorf("trying, BootedRelease = %q, want build local-1", got)
	}
	err = os.WriteFile(filepath.Join(dir, stateFile), []byte("{"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if got := BootedRelease(dir, false); got != "" {
		t.Errorf("with a bad state, BootedRelease = %q, want none", got)
	}
}

// TestImageOfARelease takes nothing older than the release a node's image was
// built as, though no release the client installed gave it its files, and
// stages a newer one as usual.
func TestImageOfARelease(t *testing.T) {
	p := newProject(t)
	p.publish("2026.12.7", p.signer)
	p.point("stable", 1, "2026.12.7", p.signer)
	booted := imageBoot
	booted.Release = version(t, "2026.12.8")
	n := newNode(t, p, t.TempDir(), booted)
	ctx := context.Background()

	n.Tick(ctx)
	if n.staged() != "" {
		t.Fatalf("a node on the image of 2026.12.8 staged %q", n.staged())
	}
	running := n.Status().Running
	if running == nil || running.String() != "2026.12.8" {
		t.Fatalf("running %v, want the image's release", running)
	}
	older := p.feed[base+"/r2026.12.7/"+manifestFile]
	kernel, initramfs := files("2026.12.7")
	_, err := n.Push(older, kernel, initramfs)
	if err == nil {
		t.Fatal("took a push of an older release than the image's")
	}

	p.publish("2026.12.9", p.signer)
	p.point("stable", 2, "2026.12.9", p.signer)
	err = n.Check(ctx, n.Settings())
	if err != nil || n.staged() != "2026.12.9" {
		t.Fatalf("staged %q: %v", n.staged(), err)
	}
	n.now = time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC)
	n.Tick(ctx)
	n = n.boot(t, p, true)
	running = n.Status().Running
	if running == nil || running.String() != "2026.12.9" || n.staged() != "" {
		t.Fatalf("running %v, staged %q", running, n.staged())
	}
}
