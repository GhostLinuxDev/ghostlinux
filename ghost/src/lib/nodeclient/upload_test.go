package nodeclient

import (
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

// The signed manifest goes before the executable, so that a node can take
// the executable's limit from it, and the executable is read from its file.
func TestReleaseBody(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "app")
	err := os.WriteFile(binary, []byte("the app"), 0755)
	testutil.NoError(t, err)
	files := ReleaseFiles{Binary: binary, Manifest: []byte("{}"), Signature: []byte("sig")}
	body, contentType, err := releaseBody(files)
	testutil.NoError(t, err)
	defer body.Close()
	_, params, err := mime.ParseMediaType(contentType)
	testutil.NoError(t, err)
	parts := multipart.NewReader(body, params["boundary"])
	for _, want := range []struct{ field, data string }{{"manifest", "{}"}, {"signature", "sig"}, {"app", "the app"}} {
		part, err := parts.NextPart()
		testutil.NoError(t, err)
		data, err := io.ReadAll(part)
		testutil.NoError(t, err)
		if part.FormName() != want.field || string(data) != want.data {
			t.Fatalf("got %s = %q, want %s = %q", part.FormName(), data, want.field, want.data)
		}
	}
	_, err = parts.NextPart()
	if err != io.EOF {
		t.Fatalf("expected end of upload, got %v", err)
	}
}
