// Package pages serves the website's pages and its static files.
package pages

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	texttemplate "text/template"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

// pagePolicy is the Content-Security-Policy of the site's pages.
const pagePolicy = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const (
	htmlType = "text/html; charset=utf-8"
	svgType  = "image/svg+xml"

	// hour is how long most files are cached for.
	hour = "public, max-age=3600"
	// forever is for a file that never changes under its name.
	forever = "public, max-age=31536000, immutable"
)

const (
	// layoutFile is the template every page is shown in.
	layoutFile = "src/pages/views/app/layout.html"
	// Only the home and blog pages use listing templates.
	homeFile = "src/pages/views/app/home.md"
	blogFile = "src/pages/views/app/blog.md"
	// Each post also appears in the blog index, feed.xml, sitemap.xml and llms.txt.
	postsFolder = "src/pages/views/blog"
	// homePosts is how many posts the home page lists, the newest.
	homePosts = 10
)

// Templates receive the post list. Other files are served verbatim.
type file struct {
	name, contentType, cache string
	template                 bool
	body                     []byte
}

// staticFiles lists the only static assets the site serves.
var staticFiles = map[string]file{
	"/sitemap.xml": {name: "src/pages/views/app/sitemap.xml", contentType: "application/xml; charset=utf-8", cache: hour, template: true},
	"/feed.xml":    {name: "src/pages/views/app/feed.xml", contentType: "application/atom+xml; charset=utf-8", cache: hour, template: true},
	"/robots.txt":  {name: "public/robots.txt", contentType: "text/plain; charset=utf-8", cache: hour},
	// llms.txt describes the site for language models, as llmstxt.org sets out.
	"/llms.txt": {name: "public/llms.txt", contentType: "text/markdown; charset=utf-8", cache: hour, template: true},

	"/assets/style.css":   {name: "assets/styles/style.css", contentType: "text/css; charset=utf-8", cache: hour},
	"/assets/ghost.svg":   {name: "assets/images/ghost.svg", contentType: svgType, cache: hour},
	"/assets/favicon.svg": {name: "assets/images/favicon.svg", contentType: svgType, cache: hour},
	// Self-host Raleway Latin (300–700, Google Fonts, SIL OFL 1.1) to avoid
	// third-party requests.
	"/assets/raleway-latin.woff2": {name: "assets/fonts/raleway-latin.woff2", contentType: "font/woff2", cache: forever},
}

var (
	// served is the blog page, and each post and static file, by its path.
	served map[string]file
	posts  []document
	layout *template.Template
	home   listPage
)

// Configure loads files and renders posts before Register. Missing files and
// render errors fail startup.
func Configure(files fs.FS) error {
	var err error
	layout, err = template.ParseFS(files, layoutFile)
	if err != nil {
		return err
	}
	posts, err = readPosts(files, postsFolder)
	if err != nil {
		return err
	}
	home, err = readListPage(files, homeFile, "/")
	if err != nil {
		return err
	}
	_, err = renderHome("", "")
	if err != nil {
		return fmt.Errorf("%s: %w", homeFile, err)
	}
	blog, err := readListPage(files, blogFile, "/blog")
	if err != nil {
		return err
	}
	body, err := blog.render(listing{Posts: posts})
	if err != nil {
		return fmt.Errorf("%s: %w", blogFile, err)
	}
	served = map[string]file{blog.Path: {contentType: htmlType, cache: hour, body: body}}
	for path, f := range staticFiles {
		f.body, err = readStatic(files, f)
		if err != nil {
			return fmt.Errorf("the file for %s: %w", path, err)
		}
		served[path] = f
	}
	for _, post := range posts {
		body, err := renderPage(post, post.HTML)
		if err != nil {
			return fmt.Errorf("%s: %w", post.Path, err)
		}
		served[post.Path] = file{contentType: htmlType, cache: hour, body: body}
	}
	return nil
}

// readStatic returns what to serve for f.
func readStatic(files fs.FS, f file) ([]byte, error) {
	if !f.template {
		return fs.ReadFile(files, f.name)
	}
	t, err := texttemplate.ParseFS(files, f.name)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = t.Execute(&out, listing{Posts: posts})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Register adds the home page, the blog page, the posts and the static files to mux.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", HandleHome)
	mux.HandleFunc("GET /blog", HandleFile)
	mux.HandleFunc("GET /blog/{post}", HandleFile)
	for path := range staticFiles {
		mux.HandleFunc("GET "+path, HandleFile)
	}
}

// page is what the layout shows.
type page struct {
	document
	Content template.HTML
}

// Home reports whether p is the home page.
func (p page) Home() bool {
	return p.Path == "/"
}

// renderPage returns d in the layout, with content as its content.
func renderPage(d document, content []byte) ([]byte, error) {
	var out bytes.Buffer
	err := layout.Execute(&out, page{document: d, Content: template.HTML(content)})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Only the home page receives releases in its listing.
type listing struct {
	Stable, Testing string
	Posts           []document
}

// listPage is a page whose content is a template, given a listing.
type listPage struct {
	document
	content *template.Template
}

// readListPage reads the Markdown file called name, to be served at path.
func readListPage(files fs.FS, name, path string) (listPage, error) {
	d, err := readDocument(files, name, path)
	if err != nil {
		return listPage{}, err
	}
	content, err := template.New(name).Parse(string(d.HTML))
	if err != nil {
		return listPage{}, err
	}
	return listPage{document: d, content: content}, nil
}

// render returns the page, showing l.
func (p listPage) render(l listing) ([]byte, error) {
	var content bytes.Buffer
	err := p.content.Execute(&content, l)
	if err != nil {
		return nil, err
	}
	return renderPage(p.document, content.Bytes())
}

func renderHome(stable, testing string) ([]byte, error) {
	newest := posts[:min(homePosts, len(posts))]
	return home.render(listing{Stable: stable, Testing: testing, Posts: newest})
}

// HandleHome serves the home page, with the releases each channel names.
func HandleHome(w http.ResponseWriter, r *http.Request) {
	var stable, testing string
	for _, r := range updates.Current() {
		switch r.Channel {
		case "stable":
			stable = r.Version
		case "testing":
			testing = r.Version
		}
	}
	body, err := renderHome(stable, testing)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", htmlType)
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Write(body)
}

// HandleFile serves the blog page, post or static file at the request's path.
func HandleFile(w http.ResponseWriter, r *http.Request) {
	f, ok := served[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", f.contentType)
	w.Header().Set("Cache-Control", f.cache)
	if f.contentType == htmlType {
		w.Header().Set("Content-Security-Policy", pagePolicy)
	}
	w.Write(f.body)
}
