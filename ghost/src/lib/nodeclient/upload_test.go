package nodeclient

import (
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

// The signed manifest goes before the executable, so that a node can take
// the executable's limit from it, and the executable is read from its file.
func TestReleaseBody(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "app")
	err := os.WriteFile(binary, []byte("the app"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	files := ReleaseFiles{Binary: binary, Manifest: []byte("{}"), Signature: []byte("sig")}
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
