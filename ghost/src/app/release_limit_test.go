package app

import (
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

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
		manifest := appbuild.Manifest{MaxReleaseMB: test.asked}
		status := nodeclient.Status{MaxReleaseMB: test.node}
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

// The signed manifest goes before the executable, so that a node can take
// the executable's limit from it, and the executable is read from its file.
func TestReleaseBody(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "app")
	err := os.WriteFile(binary, []byte("the app"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	files := releaseFiles{binary: binary, manifest: []byte("{}"), signature: []byte("sig")}
	body, contentType, err := releaseBody(files)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	var fields []string
	sent := readUpload(t, contentType, body, &fields)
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
