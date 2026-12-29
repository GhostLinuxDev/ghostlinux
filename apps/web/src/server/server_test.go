package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/pages"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

func testRoutes(t *testing.T) http.Handler {
	t.Helper()
	err := pages.Configure(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	updates.Configure(updates.NewFeed(updates.DefaultUpstream, http.DefaultClient, nil))
	return routes()
}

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

func TestFeed(t *testing.T) {
	handler := testRoutes(t)
	var feed struct {
		XMLName xml.Name  `xml:"http://www.w3.org/2005/Atom feed"`
		Updated time.Time `xml:"updated"`
		Entries []struct {
			Title   string    `xml:"title"`
			ID      string    `xml:"id"`
			Updated time.Time `xml:"updated"`
			Summary string    `xml:"summary"`
		} `xml:"entry"`
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/feed.xml", nil))
	err := xml.Unmarshal(w.Body.Bytes(), &feed)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	if len(feed.Entries) == 0 {
		t.Fatal("feed lists no posts")
	}
	if !feed.Updated.Equal(feed.Entries[0].Updated) {
		t.Errorf("feed updated %v, newest post %v", feed.Updated, feed.Entries[0].Updated)
	}
	for _, e := range feed.Entries {
		if e.Title == "" || e.Summary == "" || e.Updated.IsZero() || !strings.HasPrefix(e.ID, "https://ghostlinux.dev/blog/") {
			t.Errorf("incomplete entry: %+v", e)
		}
	}
}

func TestReferrerHost(t *testing.T) {
	for referrer, want := range map[string]string{
		"": "",
		"https://news.example.com/item?id=1&token=private": "news.example.com",
		"https://user:private@example.com:8443/":           "example.com",
		"android-app://com.example.reader/":                "com.example.reader",
		"not a url":                                        "",
		"https://%zz/":                                     "",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Referer", referrer)
		got := referrerHost(r)
		if got != want {
			t.Errorf("%q: got %q, want %q", referrer, got, want)
		}
	}
}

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
