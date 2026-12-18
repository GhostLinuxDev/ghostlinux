package pages

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
)

// markdown converts a page's Markdown, with tables and lists of terms. It lets
// HTML through, for what Markdown can't say, as only the site's authors write
// the pages.
var markdown = goldmark.New(
	goldmark.WithExtensions(extension.Table, extension.DefinitionList),
	goldmark.WithRendererOptions(html.WithUnsafe()),
)

// document is a page written in Markdown. The file starts with its details,
// each on a line as "name: value", between two lines of "---".
type document struct {
	// Path is the page's path on the site.
	Path string
	// Title is the page's heading, and TabTitle its title in a browser tab.
	Title, TabTitle string
	// Link is the text of a link to the page, the title unless it has another.
	Link        string
	Description string
	// Published is the day of a post, from its file's name, and zero for any
	// other page.
	Published time.Time
	// HTML is the page's content, converted.
	HTML []byte
}

// Date is the day the page was published, as it shows it.
func (d document) Date() string {
	if d.Published.IsZero() {
		return ""
	}
	return d.Published.Format("January 2, 2006")
}

// readPosts returns the posts in the folder dir, newest first. A post's file
// is named by its day and its address: 2026-12-19-why-no-ssh.md is served at
// /blog/why-no-ssh. Posts of one day are in reverse order of their names.
func readPosts(files fs.FS, dir string) ([]document, error) {
	names, err := fs.Glob(files, path.Join(dir, "*.md"))
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no posts in %s", dir)
	}
	slices.Sort(names)
	slices.Reverse(names)
	var posts []document
	paths := map[string]string{}
	for _, name := range names {
		day, address, err := parsePostName(path.Base(name))
		if err != nil {
			return nil, err
		}
		post, err := readDocument(files, name, "/blog/"+address)
		if err != nil {
			return nil, err
		}
		other, ok := paths[post.Path]
		if ok {
			return nil, fmt.Errorf("%s and %s are both served at %s", other, name, post.Path)
		}
		paths[post.Path] = name
		post.Published = day
		posts = append(posts, post)
	}
	return posts, nil
}

// parsePostName returns the day and the address in the name of a post's file.
func parsePostName(name string) (time.Time, string, error) {
	base := strings.TrimSuffix(name, ".md")
	if len(base) <= len("2006-01-02-") || base[len(time.DateOnly)] != '-' {
		return time.Time{}, "", fmt.Errorf("%s: a post's file is named like 2026-12-19-why-no-ssh.md", name)
	}
	day, err := time.Parse(time.DateOnly, base[:len(time.DateOnly)])
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%s: the date: %w", name, err)
	}
	return day, base[len("2006-01-02-"):], nil
}

// readDocument reads the Markdown file called name, to be served at path.
func readDocument(files fs.FS, name, path string) (document, error) {
	source, err := fs.ReadFile(files, name)
	if err != nil {
		return document{}, err
	}
	d, err := parseDocument(source)
	if err != nil {
		return document{}, fmt.Errorf("%s: %w", name, err)
	}
	d.Path = path
	return d, nil
}

// parseDocument reads a page's details, and converts the rest to HTML.
func parseDocument(source []byte) (document, error) {
	rest, ok := strings.CutPrefix(string(source), "---\n")
	if !ok {
		return document{}, fmt.Errorf("the first line is not ---")
	}
	details, body, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return document{}, fmt.Errorf("no line of --- ends the details")
	}
	var d document
	for line := range strings.Lines(details) {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return document{}, fmt.Errorf("%q is not name: value", strings.TrimSpace(line))
		}
		value = strings.TrimSpace(value)
		switch name {
		case "title":
			d.Title = value
		case "tab_title":
			d.TabTitle = value
		case "link":
			d.Link = value
		case "description":
			d.Description = value
		default:
			return document{}, fmt.Errorf("unknown detail %q", name)
		}
	}
	if d.Title == "" || d.Description == "" {
		return document{}, fmt.Errorf("a page needs a title and a description")
	}
	if d.TabTitle == "" {
		d.TabTitle = d.Title + " - Ghost Linux"
	}
	if d.Link == "" {
		d.Link = d.Title
	}
	var out bytes.Buffer
	err := markdown.Convert([]byte(body), &out)
	if err != nil {
		return document{}, err
	}
	d.HTML = out.Bytes()
	return d, nil
}
