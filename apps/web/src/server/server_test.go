package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/pages"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

// testRoutes returns the site's routes, serving the files in the web app's
// folder and a feed that has checked no channel.
func testRoutes(t *testing.T) http.Handler {
	t.Helper()
	err := pages.Configure(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	updates.Configure(updates.NewFeed(updates.DefaultUpstream, http.DefaultClient, nil))
	return routes()
}

// TestRoutes checks that the home page, its stylesheet and the update paths
// share one mux, and that the home page says when a channel names nothing.
func TestRoutes(t *testing.T) {
	handler := testRoutes(t)
	for path, want := range map[string]string{
		"/":                           "none yet",
		"/assets/style.css":           "--accent",
		"/health":                     "ok",
		"/blog":                       "/blog/why-no-ssh",
		"/blog/recent-linux-cves":     "Total still open",
		"/blog/recent-go-cves":        "Keep Go up to date",
		"/blog/dirty-wrap":            "CVE-2026-145930",
		"/blog/why-no-ssh":            "What is ssh used for?",
		"/assets/raleway-latin.woff2": "wOF2",
		"/assets/ghost.svg":           "<svg",
		"/assets/favicon.svg":         "<svg",
		"/sitemap.xml":                "https://ghostlinux.dev/blog/dirty-wrap",
		"/robots.txt":                 "Sitemap: https://ghostlinux.dev/sitemap.xml",
		"/llms.txt":                   "# Ghost Linux",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %q", path, w.Code, w.Body.String()[:min(80, w.Body.Len())])
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/channels/stable.json", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("a channel the feed has not checked: %d", w.Code)
	}
}

// TestSitemap checks that the sitemap parses and that each page it lists is
// served.
func TestSitemap(t *testing.T) {
	handler := testRoutes(t)
	var set struct {
		URLs []struct {
			Loc string `xml:"loc"`
		} `xml:"url"`
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	err := xml.Unmarshal(w.Body.Bytes(), &set)
	if err != nil {
		t.Fatalf("sitemap: %v", err)
	}
	if len(set.URLs) == 0 {
		t.Fatal("sitemap lists no pages")
	}
	for _, u := range set.URLs {
		path, ok := strings.CutPrefix(u.Loc, "https://ghostlinux.dev")
		if !ok {
			t.Errorf("%s: not on https://ghostlinux.dev", u.Loc)
			continue
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", u.Loc, w.Code)
		}
	}
}
