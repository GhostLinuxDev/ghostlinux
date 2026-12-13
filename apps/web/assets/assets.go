// Package assets holds the site's stylesheet, font and images, embedded in
// the app, and serves them under /assets/.
package assets

import (
	_ "embed"
	"net/http"
)

// Ghost is the site's ghost, shown on the home page.
//
//go:embed images/ghost.svg
var Ghost []byte

// Favicon is the icon browsers show for the site.
//
//go:embed images/favicon.svg
var Favicon []byte

// Style is the stylesheet the site's pages share.
//
//go:embed styles/style.css
var Style []byte

// Font is Raleway's Latin variable font, weights 300 to 700, from Google
// Fonts under the SIL Open Font License 1.1. It is served from the site, so
// that a visit sends nothing to another site.
//
//go:embed fonts/raleway-latin.woff2
var Font []byte

// Register adds the assets to mux, under /assets/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/style.css", HandleStyle)
	mux.HandleFunc("GET /assets/raleway-latin.woff2", HandleFont)
	mux.HandleFunc("GET /assets/ghost.svg", HandleGhost)
	mux.HandleFunc("GET /assets/favicon.svg", HandleFavicon)
}

// HandleStyle serves the home page's stylesheet.
func HandleStyle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(Style)
}

// HandleGhost serves the ghost the home page shows.
func HandleGhost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(Ghost)
}

// HandleFavicon serves the site's icon, which the pages name as an SVG.
func HandleFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(Favicon)
}

// HandleFont serves the font the stylesheet names. It never changes under
// its name, so it is cached for a year.
func HandleFont(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(Font)
}
