package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestHealthReportsTheGitHelper(t *testing.T) {
	t.Cleanup(func() { setGit("", nil) })
	handler := routes()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	setGit("git version 2.56.1", nil)
	w := get("/health")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "git version 2.56.1") {
		t.Fatalf("with the helper: %d %s", w.Code, w.Body)
	}

	setGit("", errors.New("no such file"))
	w = get("/health")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "no such file") {
		t.Fatalf("without the helper: %d %s", w.Code, w.Body)
	}
}

// Until the app has accounts it serves no repository at all.
func TestOtherPathsAreNotFound(t *testing.T) {
	handler := routes()
	for _, path := range []string{"/", "/demo.git/info/refs?service=git-upload-pack", "/demo.git/HEAD", "/admin/repos"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", path, w.Code)
		}
	}
}

func TestGitVersionNeedsTheHelper(t *testing.T) {
	_, err := gitVersion(context.Background(), filepath.Join(t.TempDir(), "git"))
	if err == nil {
		t.Fatal("a helper that is not there gave a version")
	}
}
