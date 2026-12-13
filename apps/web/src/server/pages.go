package server

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/assets"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

//go:embed views/home.html
var homeSource string

//go:embed style.css
var style []byte

//go:embed views/cves.html
var cvesPage []byte

//go:embed views/go-cves.html
var goCVEsPage []byte

// font is Raleway's Latin variable font, weights 300 to 700, from Google
// Fonts under the SIL Open Font License 1.1. It is served from the site, so
// that a visit sends nothing to another site.
//
//go:embed raleway-latin.woff2
var font []byte

// pagePolicy is the Content-Security-Policy of the site's pages.
const pagePolicy = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var homeTemplate = template.Must(template.New("home").Parse(homeSource))

// homePage is what the home page shows.
type homePage struct {
	Stable, Testing string
}

// HandleHome serves the home page, with the releases each channel names.
func HandleHome(w http.ResponseWriter, r *http.Request) {
	page := homePage{}
	for _, r := range updates.Current() {
		switch r.Channel {
		case "stable":
			page.Stable = r.Version
		case "testing":
			page.Testing = r.Version
		}
	}
	var out bytes.Buffer
	err := homeTemplate.Execute(&out, page)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(out.Bytes())
}

// HandleLinuxCVEs serves the page that compares the CVEs that apply to Ghost
// Linux with those that apply to a Debian cloud server.
func HandleLinuxCVEs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(cvesPage)
}

// HandleGoCVEs serves the page that compares the Go CVEs that apply to Ghost
// Linux with those that apply to the same code built with an older Go.
func HandleGoCVEs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(goCVEsPage)
}

// HandleStyle serves the home page's stylesheet.
func HandleStyle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(style)
}

// HandleGhost serves the ghost the home page shows.
func HandleGhost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(assets.Ghost)
}

// HandleFavicon serves the site's icon, which the pages name as an SVG.
func HandleFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(assets.Favicon)
}

// HandleFont serves the font the stylesheet names. It never changes under
// its name, so it is cached for a year.
func HandleFont(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(font)
}
