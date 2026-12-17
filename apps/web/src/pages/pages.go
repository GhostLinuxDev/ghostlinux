// Package pages serves the website's pages, sitemap, robots.txt and llms.txt.
package pages

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

//go:embed views/home.html
var homeSource string

//go:embed views/cves.html
var cvesPage []byte

//go:embed views/go-cves.html
var goCVEsPage []byte

//go:embed views/dirty-wrap.html
var dirtyWrapPage []byte

//go:embed views/why-no-ssh.html
var whyNoSSHPage []byte

// sitemap lists the site's pages for search engines. Add a page here when
// Register gains one.
//
//go:embed views/sitemap.xml
var sitemap []byte

// robots tells crawlers that they may read every page, and where the sitemap
// is.
//
//go:embed views/robots.txt
var robots []byte

// llms describes the site in markdown for language models, as llmstxt.org
// sets out. Add a page here when Register gains one.
//
//go:embed views/llms.txt
var llms []byte

// pagePolicy is the Content-Security-Policy of the site's pages.
const pagePolicy = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var homeTemplate = template.Must(template.New("home").Parse(homeSource))

// Register adds the pages, the sitemap, robots.txt and llms.txt to mux.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", HandleHome)
	mux.HandleFunc("GET /sitemap.xml", HandleSitemap)
	mux.HandleFunc("GET /robots.txt", HandleRobots)
	mux.HandleFunc("GET /llms.txt", HandleLLMs)
	mux.HandleFunc("GET /blog/recent-linux-cves", HandleLinuxCVEs)
	mux.HandleFunc("GET /blog/recent-go-cves", HandleGoCVEs)
	mux.HandleFunc("GET /blog/dirty-wrap", HandleDirtyWrap)
	mux.HandleFunc("GET /blog/why-no-ssh", HandleWhyNoSSH)
}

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
// Linux with those that apply to Ubuntu and Debian servers.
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

// HandleDirtyWrap serves the post on Dirty Wrap, CVE-2026-145930, and why
// Ghost Linux is not affected.
func HandleDirtyWrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(dirtyWrapPage)
}

// HandleWhyNoSSH serves the post on why a node has no ssh and no shell, and
// what does their jobs.
func HandleWhyNoSSH(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(whyNoSSHPage)
}

// HandleSitemap serves the sitemap, which lists the site's pages.
func HandleSitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(sitemap)
}

// HandleRobots serves robots.txt, which lets crawlers read every page.
func HandleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(robots)
}

// HandleLLMs serves llms.txt, which describes the site for language models.
func HandleLLMs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(llms)
}
