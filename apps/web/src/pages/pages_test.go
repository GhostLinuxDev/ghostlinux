package pages

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// TestPostsListed checks that the blog page, sitemap.xml and llms.txt list
// every post, and that posts are newest first.
func TestPostsListed(t *testing.T) {
	err := Configure(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{
		"the blog page": string(served["/blog"].body),
		"sitemap.xml":   string(served["/sitemap.xml"].body),
		"llms.txt":      string(served["/llms.txt"].body),
	}
	for i, post := range posts {
		for name, list := range lists {
			if !strings.Contains(list, post.Path) {
				t.Errorf("%s doesn't list %s", name, post.Path)
			}
		}
		if i > 0 && post.Published.After(posts[i-1].Published) {
			t.Errorf("%s is after an older post", post.Path)
		}
	}
}

// TestHomePosts checks that the home page lists only the newest posts.
func TestHomePosts(t *testing.T) {
	err := Configure(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	posts = nil
	for i := range homePosts + 2 {
		posts = append(posts, document{Path: fmt.Sprintf("/blog/post-%d.", i), Link: "Post"})
	}
	body, err := renderHome("", "")
	if err != nil {
		t.Fatal(err)
	}
	for i, post := range posts {
		listed := strings.Contains(string(body), post.Path)
		if listed != (i < homePosts) {
			t.Errorf("post %d: listed is %v", i, listed)
		}
	}
}

// TestLive checks that an edit and a new post show on the next request, and
// that a mistake is shown until it is mended.
func TestLive(t *testing.T) {
	files := fstest.MapFS{}
	err := fs.WalkDir(os.DirFS("../.."), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name == "." || name == "src" || name == "public" || strings.HasPrefix(name, "assets") || strings.HasPrefix(name, "src/pages") {
				return nil
			}
			return fs.SkipDir
		}
		body, err := os.ReadFile("../../" + name)
		files[name] = &fstest.MapFile{Data: body}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = Configure(files)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(mux)
	handler := Live(files, mux)
	get := func(status int, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/blog/new", nil))
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Errorf("got %d %q, want %d %q", w.Code, w.Body.String(), status, want)
		}
		if status == http.StatusOK && w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("cached: %q", w.Header().Get("Cache-Control"))
		}
	}
	write := func(text string) {
		files[postsFolder+"/2026-12-20-new.md"] = &fstest.MapFile{Data: []byte(text)}
	}
	get(http.StatusNotFound, "")
	write("---\ntitle: New\ndescription: New\n---\nOne\n")
	get(http.StatusOK, "<p>One</p>")
	write("---\ntitle: New\n---\nTwo\n")
	get(http.StatusInternalServerError, "new.md: a page needs a title and a description")
	write("---\ntitle: New\ndescription: New\n---\nTwo\n")
	get(http.StatusOK, "<p>Two</p>")
}

func TestParseDocument(t *testing.T) {
	d, err := parseDocument([]byte("---\ntitle: One: two\ndescription: Three\n---\n\n## Four\n\nUse `{{.X}}`.\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d.Title != "One: two" || d.TabTitle != "One: two - Ghost Linux" || d.Link != "One: two" {
		t.Errorf("details: %+v", d)
	}
	want := "<h2>Four</h2>\n<p>Use <code>{{.X}}</code>.</p>\n"
	if string(d.HTML) != want {
		t.Errorf("got %q, want %q", d.HTML, want)
	}
	for name, source := range map[string]string{
		"no details":     "Text\n",
		"no end":         "---\ntitle: One\n",
		"no description": "---\ntitle: One\n---\nText\n",
		"unknown detail": "---\ntitle: One\ndescription: Two\ntilte: Three\n---\nText\n",
	} {
		_, err := parseDocument([]byte(source))
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestReadPosts(t *testing.T) {
	post := &fstest.MapFile{Data: []byte("---\ntitle: One\ndescription: Two\n---\nText\n")}
	posts, err := readPosts(fstest.MapFS{
		"blog/2026-12-09-old.md":      post,
		"blog/2027-01-01-new-year.md": post,
		"blog/2026-12-19-middle.md":   post,
	}, "blog")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range posts {
		got = append(got, p.Path+" "+p.Date())
	}
	want := "/blog/new-year January 1, 2027, /blog/middle December 19, 2026, /blog/old December 9, 2026"
	if strings.Join(got, ", ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
	for name, files := range map[string]fstest.MapFS{
		"no date":         {"blog/why-no-ssh.md": post},
		"not a real date": {"blog/2026-13-19-one.md": post},
		"no address":      {"blog/2026-12-19-.md": post},
		"one address":     {"blog/2026-12-18-one.md": post, "blog/2026-12-19-one.md": post},
	} {
		_, err := readPosts(files, "blog")
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
