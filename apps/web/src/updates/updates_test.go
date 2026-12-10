package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const upstream = "https://upstream.example.com/releases/download"

// files serves files by URL, as a fake http.RoundTripper, and 404 for the
// rest.
type files map[string][]byte

func (f files) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := f[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// project publishes releases to a fake upstream, signed with a key its list
// lets sign releases.
type project struct {
	t      *testing.T
	root   keys.Signer
	signer keys.Signer
	list   []byte
	files  files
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
	envelope, err := keys.SignList(keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Scopes: []string{keys.ScopeRoot}},
		{Key: signer.Public(), Scopes: keys.DeployScopes},
	}}, root)
	if err != nil {
		t.Fatal(err)
	}
	list, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return &project{t: t, root: root, signer: signer, list: list, files: files{}}
}

// feed returns a feed of the project's upstream that trusts its root.
func (p *project) feed() *Feed {
	p.t.Helper()
	keyring, err := releaseKeyring(p.list, []keys.PublicKey{p.root.Public()})
	if err != nil {
		p.t.Fatal(err)
	}
	f := NewFeed(upstream, &http.Client{Transport: p.files}, keyring)
	Configure(f)
	return f
}

// publish puts a release on the upstream, signed by signer.
func (p *project) publish(text string, signer keys.Signer) release.Version {
	p.t.Helper()
	v, err := release.ParseVersion(text)
	if err != nil {
		p.t.Fatal(err)
	}
	kernel, image := []byte("kernel "+text), []byte("image "+text)
	data, err := release.SignManifest(release.Manifest{Version: v, Ghost: "v0.1.0", Files: []release.File{
		{Name: "bzImage", SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
		{Name: "gohost.img", SHA256: release.HashFile(image), Size: int64(len(image))},
	}}, signer)
	if err != nil {
		p.t.Fatal(err)
	}
	prefix := upstream + "/" + v.Tag() + "/"
	p.files[prefix+"manifest.json"] = data
	p.files[prefix+"bzImage"] = kernel
	p.files[prefix+"gohost.img"] = image
	return v
}

// point makes a channel name a published release.
func (p *project) point(channel string, revision uint64, v release.Version, signer keys.Signer) {
	p.t.Helper()
	manifest := p.files[upstream+"/"+v.Tag()+"/manifest.json"]
	data, err := release.SignChannel(release.Channel{Channel: channel, Revision: revision, Version: v, Manifest: release.HashFile(manifest)}, signer)
	if err != nil {
		p.t.Fatal(err)
	}
	p.files[upstream+"/channels/"+channel+".json"] = data
}

func get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestServe(t *testing.T) {
	p := newProject(t)
	v := p.publish("2026.12.3", p.signer)
	p.point(release.Testing, 1, v, p.signer)
	f := p.feed()

	// Nothing is served before the feed has checked it, and a channel with
	// no file yet is no failure.
	if get(t, "/channels/testing.json").Code != http.StatusNotFound {
		t.Fatal("served a channel file before checking it")
	}
	err := f.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	w := get(t, "/channels/testing.json")
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), p.files[upstream+"/channels/testing.json"]) {
		t.Fatalf("channel file: %d %q", w.Code, w.Body)
	}
	if get(t, "/channels/stable.json").Code != http.StatusNotFound {
		t.Fatal("served a stable channel that has no file")
	}
	w = get(t, "/r2026.12.3/manifest.json")
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), p.files[upstream+"/r2026.12.3/manifest.json"]) {
		t.Fatalf("manifest: %d", w.Code)
	}
	w = get(t, "/r2026.12.3/bzImage")
	if w.Code != http.StatusFound || w.Header().Get("Location") != upstream+"/r2026.12.3/bzImage" {
		t.Fatalf("file: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, path := range []string{"/r2026.12.3/other", "/r2026.12.4/bzImage", "/channels/other.json", "/r2026.12.3/..%2fx"} {
		if code := get(t, path).Code; code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}

	var releases []Release
	err = json.Unmarshal(get(t, "/releases.json").Body.Bytes(), &releases)
	if err != nil || len(releases) != 1 || releases[0].Version != "2026.12.3" || len(releases[0].Channels) != 1 || releases[0].Channels[0] != "testing" {
		t.Fatalf("releases %+v: %v", releases, err)
	}
	var status Status
	err = json.Unmarshal(get(t, "/status.json").Body.Bytes(), &status)
	if err != nil || status.LastSuccess.IsZero() || status.Channels["testing"].Version != "2026.12.3" {
		t.Fatalf("status %+v: %v", status, err)
	}

	// A promotion moves stable, and a newer release moves testing.
	newer := p.publish("2026.12.4", p.signer)
	p.point(release.Stable, 1, v, p.signer)
	p.point(release.Testing, 2, newer, p.signer)
	err = f.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	current := map[string]string{}
	for _, named := range Current() {
		current[named.Channel] = named.Version
	}
	if current["stable"] != "2026.12.3" || current["testing"] != "2026.12.4" {
		t.Fatalf("current %v", current)
	}
}

// TestRefusals checks that the feed keeps serving what it had when the
// upstream offers something it cannot check.
func TestRefusals(t *testing.T) {
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(p *project, v release.Version){
		"a channel file signed by a stranger": func(p *project, v release.Version) {
			p.point(release.Testing, 2, v, keys.Ed25519Signer(stranger))
		},
		"a manifest signed by a stranger": func(p *project, _ release.Version) {
			v := p.publish("2026.12.4", keys.Ed25519Signer(stranger))
			p.point(release.Testing, 2, v, p.signer)
		},
		"a file that does not match its manifest": func(p *project, _ release.Version) {
			v := p.publish("2026.12.4", p.signer)
			p.files[upstream+"/r2026.12.4/gohost.img"] = []byte("image 2026.12.5")
			p.point(release.Testing, 2, v, p.signer)
		},
		"a missing file": func(p *project, _ release.Version) {
			v := p.publish("2026.12.4", p.signer)
			delete(p.files, upstream+"/r2026.12.4/bzImage")
			p.point(release.Testing, 2, v, p.signer)
		},
		"a lower revision": func(p *project, _ release.Version) {
			v := p.publish("2026.12.4", p.signer)
			p.point(release.Testing, 1, v, p.signer)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProject(t)
			v := p.publish("2026.12.3", p.signer)
			p.point(release.Testing, 2, v, p.signer)
			f := p.feed()
			err := f.Sync(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			served := p.files[upstream+"/channels/testing.json"]
			change(p, v)
			err = f.Sync(context.Background())
			if err == nil {
				t.Fatal("the sync took it")
			}
			w := get(t, "/channels/testing.json")
			if !bytes.Equal(w.Body.Bytes(), served) || f.Status().Channels["testing"].Error == "" {
				t.Fatalf("serves %q, status %+v", w.Body, f.Status())
			}
			if get(t, "/r2026.12.4/manifest.json").Code != http.StatusNotFound {
				t.Fatal("served the refused release's manifest")
			}
		})
	}
}

func TestCheckNow(t *testing.T) {
	p := newProject(t)
	f := p.feed()
	// The clock is read by the syncs the checks start, too.
	var clock sync.Mutex
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	f.Now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		return now
	}
	lastCheck = time.Time{}
	check := func() int {
		mux := http.NewServeMux()
		Register(mux)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/check", nil))
		return w.Code
	}
	if code := check(); code != http.StatusAccepted {
		t.Fatalf("first check: %d", code)
	}
	if code := check(); code != http.StatusTooManyRequests {
		t.Fatalf("second check at once: %d", code)
	}
	clock.Lock()
	now = now.Add(CheckEvery)
	clock.Unlock()
	if code := check(); code != http.StatusAccepted {
		t.Fatalf("check a minute later: %d", code)
	}
}

func TestKeyring(t *testing.T) {
	p := newProject(t)
	other, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = releaseKeyring(p.list, []keys.PublicKey{other.Public()})
	if err == nil {
		t.Fatal("took a list its pinned roots did not sign")
	}
	t.Setenv("RELEASE_KEY_LIST", base64.StdEncoding.EncodeToString(p.list))
	t.Setenv("RELEASE_ROOTS", p.root.Public().String())
	_, err = LoadKeyring()
	if err != nil {
		t.Fatal(err)
	}
}
