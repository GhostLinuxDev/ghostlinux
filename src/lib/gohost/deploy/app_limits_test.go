package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

func TestAppLimits(t *testing.T) {
	for _, test := range []struct {
		name, kind string
		maxBytes   int64
		timeout    string
		want       contact.Limits
		wantErr    string
	}{
		{name: "none"},
		{name: "none for a service", kind: KindService},
		{name: "both", maxBytes: 4 << 30, timeout: "1h", want: contact.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}},
		{name: "the ceilings", maxBytes: MaxRequestBytes, timeout: "3h", want: contact.Limits{MaxRequestBytes: MaxRequestBytes, RequestTimeout: MaxRequestTimeout}},
		{name: "a lower size alone", maxBytes: 1 << 20, want: contact.Limits{MaxRequestBytes: 1 << 20}},
		{name: "too large", maxBytes: MaxRequestBytes + 1, wantErr: "max_request_bytes"},
		{name: "a negative size", maxBytes: -1, wantErr: "max_request_bytes"},
		{name: "too long", timeout: "3h1s", wantErr: "request_timeout"},
		{name: "too short", timeout: "10ms", wantErr: "request_timeout"},
		{name: "not a length of time", timeout: "soon", wantErr: "request_timeout"},
		{name: "a service", kind: KindService, maxBytes: 1 << 20, wantErr: "only an app's release"},
		{name: "a helper", kind: KindHelper, timeout: "1h", wantErr: "only an app's release"},
	} {
		got, err := AppLimits(test.kind, test.maxBytes, test.timeout)
		if test.wantErr == "" {
			if err != nil || got != test.want {
				t.Errorf("%s: got %+v, %v; want %+v", test.name, got, err, test.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
		}
	}
}

// A release's limits are read from its signed manifest when it starts, and
// a manifest that asks for too much is refused at upload.
func TestReleaseLimitsComeFromTheManifest(t *testing.T) {
	node, handler, _ := helperNode(t)
	binary := []byte("the app")
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	manifest := func(maxBytes int64, timeout string) []byte {
		// Marshalling a map of these values cannot fail.
		data, _ := json.Marshal(map[string]any{"schema": 1, "app": "demo", "sha256": id, "size": len(binary),
			"max_request_bytes": maxBytes, "request_timeout": timeout})
		return data
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, manifest(MaxRequestBytes+1, "1h")))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "max_request_bytes") {
		t.Fatalf("a manifest past the ceiling: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, manifest(4<<30, "1h")))
	if w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	release, err := Trust{App: "demo", Keys: node.Keys}.Release(node.Root, id)
	want := contact.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}
	if err != nil || release.Limits != want {
		t.Fatalf("the release: got %+v, %v; want the limits %+v", release, err, want)
	}
}

func TestCheckVolume(t *testing.T) {
	for _, test := range []struct {
		name, kind, volume, wantErr string
	}{
		{name: "none"},
		{name: "none for a helper", kind: KindHelper},
		{name: "an app's", volume: "volume-ghost"},
		{name: "a service's", kind: KindService, volume: "volume-db"},
		{name: "a helper's", kind: KindHelper, volume: "volume-ghost", wantErr: "a helper names no volume"},
		{name: "a path", volume: "../boot", wantErr: "name of an attached volume"},
		{name: "a device", volume: "/dev/sda", wantErr: "name of an attached volume"},
	} {
		err := CheckVolume(test.kind, test.volume)
		if test.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
		}
	}
}

// A release is named by the ID apprelease gives it, or by the SHA-256 of its
// executable, as releases were before.
func TestNamesRelease(t *testing.T) {
	manifest := apprelease.Manifest{Schema: 1, App: "canary", SHA256: "ab", Size: 10, Helpers: []string{"git"}}
	if !namesRelease(apprelease.ID(manifest), manifest) {
		t.Error("the manifest's ID was refused")
	}
	if !namesRelease("ab", manifest) {
		t.Error("the executable's SHA-256 was refused")
	}
	other := manifest
	other.Helpers = nil
	if namesRelease(apprelease.ID(other), manifest) {
		t.Error("the ID of a manifest with other helpers was taken")
	}
}

func TestReleaseLimit(t *testing.T) {
	for _, test := range []struct {
		name    string
		mb      int64
		want    int64
		wantErr bool
	}{
		{name: "the node's own", want: 64 << 20},
		{name: "a larger one", mb: 128, want: 128 << 20},
		{name: "a smaller one", mb: 1, want: 1 << 20},
		{name: "the ceiling", mb: 500, want: 500 << 20},
		{name: "past the ceiling", mb: 501, wantErr: true},
		{name: "negative", mb: -1, wantErr: true},
	} {
		got, err := ReleaseLimit(test.mb)
		if test.wantErr {
			if err == nil || !strings.Contains(err.Error(), "max_release_mb") {
				t.Errorf("%s: got %d, %v; want an error about max_release_mb", test.name, got, err)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("%s: got %d, %v; want %d", test.name, got, err, test.want)
		}
	}
}

// manifestFirstUpload returns a multipart upload of a release signed by
// testKey, with its manifest and signature before its executable, as ghost
// sends them.
func manifestFirstUpload(t *testing.T, path string, binary, manifest []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"manifest", manifest}, {"signature", ed25519.Sign(testKey, manifest)}, {"app", binary}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write(field.data)
	}
	writer.Close()
	r := httptest.NewRequest(http.MethodPut, path, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	return r
}

// An executable larger than the node's own limit is taken when its signed
// manifest, sent before it, sets max_release_mb, and the release then
// passes the check at boot.
func TestMaxReleaseMBComesFromTheManifest(t *testing.T) {
	node, handler, _ := helperNode(t)
	binary := bytes.Repeat([]byte("a"), maxUpload+1)
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	path := "/v1/releases/" + id
	manifest := func(mb int64) []byte {
		fields := map[string]any{"schema": 1, "app": "demo", "sha256": id, "size": len(binary)}
		if mb != 0 {
			fields["max_release_mb"] = mb
		}
		// Marshalling a map of these values cannot fail.
		data, _ := json.Marshal(fields)
		return data
	}
	for _, test := range []struct {
		name    string
		request *http.Request
		want    int
	}{
		{"no setting", manifestFirstUpload(t, path, binary, manifest(0)), http.StatusRequestEntityTooLarge},
		{"the setting after the executable", uploadRequest(t, path, binary, manifest(128)), http.StatusRequestEntityTooLarge},
		{"a setting smaller than the executable", manifestFirstUpload(t, path, binary, manifest(1)), http.StatusRequestEntityTooLarge},
		{"a setting past the ceiling", manifestFirstUpload(t, path, binary, manifest(MaxReleaseMB+1)), http.StatusBadRequest},
		{"a larger setting", manifestFirstUpload(t, path, binary, manifest(128)), http.StatusCreated},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, test.request)
		if w.Code != test.want {
			t.Fatalf("%s: %d %s, want %d", test.name, w.Code, w.Body, test.want)
		}
		// The executable is written to a staging folder as it arrives, which
		// is gone once the upload is refused or published.
		entries, err := os.ReadDir(filepath.Join(node.Root, "releases"))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), stagingPrefix) {
				t.Fatalf("%s: left the staging folder %s", test.name, entry.Name())
			}
		}
	}
	_, err := Trust{App: "demo", Keys: node.Keys}.Release(node.Root, id)
	if err != nil {
		t.Fatalf("the release failed its check: %v", err)
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	var status struct {
		MaxReleaseMB int64 `json:"max_release_mb"`
	}
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.MaxReleaseMB != MaxReleaseMB {
		t.Fatalf("status gives max_release_mb %d, %v; want %d", status.MaxReleaseMB, err, MaxReleaseMB)
	}
}

// A larger executable has longer to arrive, in proportion.
func TestUploadWaitFor(t *testing.T) {
	for _, test := range []struct {
		size int64
		want time.Duration
	}{
		{1 << 20, uploadTimeout},
		{uploadUnit, uploadTimeout},
		{maxUpload, 4 * uploadTimeout},
		{128 << 20, 8 * uploadTimeout},
	} {
		if got := uploadWaitFor(test.size); got != test.want {
			t.Errorf("%d bytes: %s, want %s", test.size, got, test.want)
		}
	}
}
