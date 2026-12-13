package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

// TestRoutes checks that the home page, its stylesheet and the update paths
// share one mux, and that the home page says when a channel names nothing.
func TestRoutes(t *testing.T) {
	updates.Configure(updates.NewFeed(updates.DefaultUpstream, http.DefaultClient, nil))
	handler := routes()
	for path, want := range map[string]string{
		"/":                       "none yet",
		"/style.css":              "--accent",
		"/health":                 "ok",
		"/blog/recent-linux-cves": "Total still open",
		"/blog/recent-go-cves":    "Keep Go up to date",
		"/raleway-latin.woff2":    "wOF2",
		"/ghost.svg":              "<svg",
		"/favicon.svg":            "<svg",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %q", path, w.Code, w.Body.String()[:min(80, w.Body.Len())])
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/linux/cves", nil))
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/blog/recent-linux-cves" {
		t.Errorf("the CVEs page's old path: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/channels/stable.json", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("a channel the feed has not checked: %d", w.Code)
	}
}
