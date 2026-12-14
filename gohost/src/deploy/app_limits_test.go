package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
