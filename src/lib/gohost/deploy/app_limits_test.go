package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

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
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, manifest(apprelease.MaxRequestBytes+1, "1h")))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "max_request_bytes") {
		t.Fatalf("a manifest past the ceiling: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, manifest(4<<30, "1h")))
	if w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	release, err := Trust{App: "demo", Keyring: node.Keyring}.Release(node.Root, id)
	want := route.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}
	if err != nil || release.Limits != want {
		t.Fatalf("the release: got %+v, %v; want the limits %+v", release, err, want)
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
		{"a setting past the ceiling", manifestFirstUpload(t, path, binary, manifest(apprelease.MaxReleaseMB+1)), http.StatusBadRequest},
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
	_, err := Trust{App: "demo", Keyring: node.Keyring}.Release(node.Root, id)
	if err != nil {
		t.Fatalf("the release failed its check: %v", err)
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	var status struct {
		MaxReleaseMB int64 `json:"max_release_mb"`
	}
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.MaxReleaseMB != apprelease.MaxReleaseMB {
		t.Fatalf("status gives max_release_mb %d, %v; want %d", status.MaxReleaseMB, err, apprelease.MaxReleaseMB)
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

// An executable exactly one byte above the limit used to fit the bounded
// hash reader at startup. Check both paths with the same signed manifest.
func TestReleaseOneByteOverLimit(t *testing.T) {
	node, handler, _ := helperNode(t)
	binary := bytes.Repeat([]byte("x"), (1<<20)+1)
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	data, err := json.Marshal(apprelease.Manifest{Schema: 1, App: "demo", Size: int64(len(binary)), SHA256: id, MaxReleaseMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, data))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	publish(t, node, id, map[string][]byte{"app": binary, "manifest": data, "signature": ed25519.Sign(testKey, data)})
	trust := Trust{App: "demo", Keyring: node.Keyring}
	if err := trust.Verify(node.Root, id); !errors.Is(err, errReleaseTooLarge) {
		t.Fatalf("startup: %v", err)
	}
}
