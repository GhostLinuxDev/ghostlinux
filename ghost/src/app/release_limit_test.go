package app

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseLimit(t *testing.T) {
	for _, test := range []struct {
		name   string
		config appConfig
		want   int64
	}{
		{"an app's own", appConfig{}, 64 << 20},
		{"a service's own", appConfig{Kind: kindService}, 64 << 20},
		{"a larger one", appConfig{MaxReleaseMB: 128}, 128 << 20},
	} {
		if got := releaseLimit(test.config); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}
}

// A release with max_release_mb goes only to a node that takes that much.
func TestCheckReleaseLimitOn(t *testing.T) {
	for _, test := range []struct {
		name    string
		asked   int64
		node    int64
		wantErr string
	}{
		{"none to an older node", 0, 0, ""},
		{"none to a newer node", 0, 500, ""},
		{"some to a newer node", 32, 500, ""},
		{"some to an older node", 32, 0, "upgrade it first"},
		{"more than the node takes", 64, 32, "up to 32"},
	} {
		manifest := releaseManifest{MaxReleaseMB: test.asked}
		status := deployStatus{MaxReleaseMB: test.node}
		err := checkReleaseLimitOn("production", manifest, status)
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The signed manifest goes before the executable, so that a node can take
// the executable's limit from it, and the executable is read from its file,
// in a body of a known length that can be read again.
func TestUploadStreamsTheRelease(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "app")
	err := os.WriteFile(binary, []byte("the app"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	var sent map[string]string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(data)) != r.ContentLength {
			t.Errorf("sent %d bytes with a length of %d", len(data), r.ContentLength)
		}
		sent = readUpload(t, r.Header.Get("Content-Type"), bytes.NewReader(data), &fields)
		if r.GetBody == nil {
			t.Error("the body cannot be read again")
		} else {
			again, err := r.GetBody()
			if err != nil {
				t.Fatal(err)
			}
			replayed := readUpload(t, r.Header.Get("Content-Type"), again, nil)
			again.Close()
			if replayed["app"] != "the app" {
				t.Errorf("the body read again gave the executable %q", replayed["app"])
			}
		}
		response := &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}
		return response, nil
	})
	client := &deployClient{baseURL: "https://node.test", http: &http.Client{Transport: transport}}
	files := releaseFiles{binary: binary, manifest: []byte("{}"), signature: []byte("sig")}
	err = client.upload(context.Background(), "/v1/releases/abc", files)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(fields, " ") != "manifest signature app" {
		t.Fatalf("fields sent in the order %v", fields)
	}
	if sent["manifest"] != "{}" || sent["signature"] != "sig" || sent["app"] != "the app" {
		t.Fatalf("sent %q", sent)
	}
}

// readUpload reads a multipart upload and returns its fields, appending their names to order if given.
func readUpload(t *testing.T, contentType string, body io.Reader, order *[]string) map[string]string {
	t.Helper()
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	parts := multipart.NewReader(body, params["boundary"])
	for {
		part, err := parts.NextPart()
		if err == io.EOF {
			return fields
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		fields[part.FormName()] = string(data)
		if order != nil {
			*order = append(*order, part.FormName())
		}
	}
}
