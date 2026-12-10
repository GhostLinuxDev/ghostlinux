package server

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

//go:embed views/home.html
var homeSource string

//go:embed style.css
var style []byte

//go:embed views/cves.html
var cvesPage []byte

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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Write(out.Bytes())
}

// HandleLinuxCVEs serves the page that compares the CVEs that apply to Ghost
// Linux with those that apply to a Debian cloud server.
func HandleLinuxCVEs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Write(cvesPage)
}

// HandleStyle serves the home page's stylesheet.
func HandleStyle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(style)
}
