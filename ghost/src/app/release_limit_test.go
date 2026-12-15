package app

import (
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

func TestReleaseLimit(t *testing.T) {
	for _, test := range []struct {
		name   string
		config appConfig
		want   int64
	}{
		{"an app's own", appConfig{}, defaultReleaseBytes},
		{"a service's own", appConfig{Kind: kindService}, serviceReleaseBytes},
		{"a helper's own", appConfig{Kind: kindHelper}, serviceReleaseBytes},
		{"a larger one", appConfig{MaxReleaseMB: 32}, 32 << 20},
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
// the executable's limit from it.
func TestUploadSendsManifestFirst(t *testing.T) {
	var fields []string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			return nil, err
		}
		parts := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := parts.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			fields = append(fields, part.FormName())
		}
		response := &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}
		return response, nil
	})
	client := &deployClient{baseURL: "https://node.test", http: &http.Client{Transport: transport}}
	files := releaseFiles{binary: []byte("app"), manifest: []byte("{}"), signature: []byte("sig")}
	err := client.upload(context.Background(), "/v1/releases/abc", files)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(fields, " ") != "manifest signature app" {
		t.Fatalf("fields sent in the order %v", fields)
	}
}
