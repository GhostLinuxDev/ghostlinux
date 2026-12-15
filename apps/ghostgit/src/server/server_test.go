package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// testTokens are the secrets of the tokens setupGit makes, by name.
type testTokens map[string]string

// setupGit points the app at this machine's git, in place of the helper,
// and at a new volume, with tokens of each kind. It skips the test where
// there is no git.
func setupGit(t *testing.T) testTokens {
	t.Helper()
	output, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git is not installed")
	}
	oldGit, oldExec, oldData, oldAccounts, oldLimit := gitPath, execPath, dataDir, accounts, failedLogins
	t.Cleanup(func() {
		gitPath, execPath, dataDir, accounts, failedLogins = oldGit, oldExec, oldData, oldAccounts, oldLimit
	})
	execPath = strings.TrimSpace(string(output))
	gitPath = filepath.Join(execPath, "git")
	dataDir = t.TempDir()
	failedLogins = ratelimit.New(20, time.Minute)
	err = prepareStorage()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testTokens{}
	config := map[string]string{}
	for name, rights := range map[string]string{
		"admin":  "push=*:admin",
		"reader": "read=demo",
		"pusher": "push=demo",
		"other":  "push=elsewhere",
	} {
		secret, line, err := tokens.New(name, rights)
		if err != nil {
			t.Fatal(err)
		}
		key, value, _ := strings.Cut(line, "=")
		config[key] = value
		secrets[name] = secret
	}
	accounts, err = tokens.Parse(config)
	if err != nil {
		t.Fatal(err)
	}
	return secrets
}

// serve sends a request through the app's routes, signed in with secret
// when it isn't empty.
func serve(method, target, secret string, body io.Reader, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, body)
	if secret != "" {
		r.SetBasicAuth("git", secret)
	}
	for name, value := range header {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	routes().ServeHTTP(w, r)
	return w
}

func postRepo(t *testing.T, secret, body string) *httptest.ResponseRecorder {
	t.Helper()
	return serve(http.MethodPost, "/admin/repos", secret, strings.NewReader(body), nil)
}

func TestHealthReportsTheGitHelper(t *testing.T) {
	t.Cleanup(func() { setGit("", nil); setStorage(nil) })
	get := func() *httptest.ResponseRecorder { return serve(http.MethodGet, "/health", "", nil, nil) }

	setGit("git version 2.56.1", nil)
	w := get()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "git version 2.56.1") {
		t.Fatalf("with the helper: %d %s", w.Code, w.Body)
	}

	setStorage(errors.New("no volume"))
	w = get()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "no volume") {
		t.Fatalf("without the volume: %d %s", w.Code, w.Body)
	}

	setGit("", errors.New("no such file"))
	w = get()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "no such file") {
		t.Fatalf("without the helper: %d %s", w.Code, w.Body)
	}
}

func TestGitVersionNeedsTheHelper(t *testing.T) {
	_, err := gitVersion(context.Background(), filepath.Join(t.TempDir(), "git"))
	if err == nil {
		t.Fatal("a helper that is not there gave a version")
	}
}

// Only git's smart protocol is served, on valid repository names.
func TestOtherPathsAreRefused(t *testing.T) {
	secrets := setupGit(t)
	for target, want := range map[string]int{
		"/":                            http.StatusNotFound,
		"/demo.git/HEAD":               http.StatusNotFound,
		"/demo.git/objects/info/packs": http.StatusNotFound,
		"/admin/repos":                 http.StatusNotFound,
		"/Demo.git/info/refs?service=git-upload-pack":           http.StatusNotFound,
		"/a/b/c.git/info/refs?service=git-upload-pack":          http.StatusNotFound,
		"/team/.new-0011.git/info/refs?service=git-upload-pack": http.StatusNotFound,
		"/demo.git/info/refs":                                   http.StatusForbidden,
		"/demo.git/info/refs?service=git-upload-archive":        http.StatusForbidden,
	} {
		w := serve(http.MethodGet, target, secrets["admin"], nil, nil)
		if w.Code != want {
			t.Errorf("%s: got %d, want %d", target, w.Code, want)
		}
	}
	w := serve(http.MethodGet, "/demo.git/git-upload-pack", secrets["admin"], nil, nil)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET of an RPC: %d", w.Code)
	}
}

func TestCreateRepo(t *testing.T) {
	secrets := setupGit(t)
	body := `{"name":"team/demo","branch":"trunk","deny_force_push":true}`
	if w := postRepo(t, "", body); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("without a token: %d", w.Code)
	}
	if w := postRepo(t, secrets["pusher"], body); w.Code != http.StatusForbidden {
		t.Fatalf("without the admin right: %d", w.Code)
	}
	for _, bad := range []string{`{"name":"Demo"}`, `{"name":"demo","branch":"a..b"}`, `{"name":"demo","object_format":"md5"}`, `{"name":"demo","extra":1}`, `not json`} {
		if w := postRepo(t, secrets["admin"], bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	if w := postRepo(t, secrets["admin"], body); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w := postRepo(t, secrets["admin"], body); w.Code != http.StatusConflict {
		t.Fatalf("create again: %d", w.Code)
	}
	dir := repoDir("team/demo")
	head, _ := os.ReadFile(filepath.Join(dir, "HEAD"))
	config, _ := os.ReadFile(filepath.Join(dir, "config"))
	if !strings.Contains(string(head), "refs/heads/trunk") {
		t.Errorf("HEAD: %s", head)
	}
	for _, want := range []string{"fsckobjects = true", "autodetach = false", "denynonfastforwards = true"} {
		if !strings.Contains(strings.ToLower(string(config)), want) {
			t.Errorf("config lacks %q:\n%s", want, config)
		}
	}
	hooks, _ := os.ReadDir(filepath.Join(dir, "hooks"))
	if len(hooks) != 0 || isPublic(dir) {
		t.Errorf("hooks %v, public %v", hooks, isPublic(dir))
	}
	leftover, _ := filepath.Glob(filepath.Join(reposDir(), "team", ".new-*"))
	if len(leftover) != 0 {
		t.Errorf("left %v", leftover)
	}
}

func TestAccess(t *testing.T) {
	secrets := setupGit(t)
	postRepo(t, secrets["admin"], `{"name":"demo"}`)
	postRepo(t, secrets["admin"], `{"name":"open","public":true}`)
	refs := func(repo, service, secret string) *httptest.ResponseRecorder {
		return serve(http.MethodGet, "/"+repo+".git/info/refs?service="+service, secret, nil, nil)
	}
	for _, c := range []struct {
		repo, service, token string
		want                 int
	}{
		{"demo", "git-upload-pack", "", http.StatusUnauthorized},
		{"demo", "git-upload-pack", "reader", http.StatusOK},
		{"demo", "git-receive-pack", "reader", http.StatusForbidden},
		{"demo", "git-receive-pack", "pusher", http.StatusOK},
		{"demo", "git-upload-pack", "other", http.StatusNotFound},
		{"missing", "git-upload-pack", "admin", http.StatusNotFound},
		{"missing", "git-upload-pack", "", http.StatusUnauthorized},
		{"open", "git-upload-pack", "", http.StatusOK},
		{"open", "git-upload-pack", "other", http.StatusOK},
		{"open", "git-receive-pack", "", http.StatusUnauthorized},
		{"open", "git-receive-pack", "reader", http.StatusNotFound},
	} {
		w := refs(c.repo, c.service, secrets[c.token])
		if w.Code != c.want {
			t.Errorf("%s %s as %q: got %d, want %d: %s", c.repo, c.service, c.token, w.Code, c.want, w.Body)
		}
	}

	w := refs("demo", "git-upload-pack", secrets["reader"])
	if w.Header().Get("Content-Type") != "application/x-git-upload-pack-advertisement" || !strings.HasPrefix(w.Body.String(), "001e# service=git-upload-pack\n0000") {
		t.Errorf("v0 advertisement: %q %q", w.Header().Get("Content-Type"), w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-cache") {
		t.Errorf("Cache-Control %q", w.Header().Get("Cache-Control"))
	}
	w = serve(http.MethodGet, "/demo/info/refs?service=git-upload-pack", secrets["reader"], nil, map[string]string{"Git-Protocol": "version=2"})
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), "000eversion 2\n") {
		t.Errorf("v2 advertisement, with no .git: %d %q", w.Code, w.Body.String())
	}
}

func TestWrongPasswordsAreLimited(t *testing.T) {
	secrets := setupGit(t)
	postRepo(t, secrets["admin"], `{"name":"demo"}`)
	target := "/demo.git/info/refs?service=git-upload-pack"
	for i := range 20 {
		w := serve(http.MethodGet, target, "wrong", nil, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	w := serve(http.MethodGet, target, secrets["reader"], nil, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("after 20 wrong passwords: %d", w.Code)
	}
}

func TestRPCChecksItsBody(t *testing.T) {
	secrets := setupGit(t)
	postRepo(t, secrets["admin"], `{"name":"demo"}`)
	target := "/demo.git/git-upload-pack"
	w := serve(http.MethodPost, target, secrets["reader"], strings.NewReader("0000"), map[string]string{"Content-Type": "text/plain"})
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content type: %d", w.Code)
	}
	w = serve(http.MethodPost, target, secrets["reader"], strings.NewReader("not gzip"), map[string]string{
		"Content-Type": "application/x-git-upload-pack-request", "Content-Encoding": "gzip"})
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad gzip: %d", w.Code)
	}
}

// watchedBody notes whether the response's headers had been sent when git
// first read the body.
type watchedBody struct {
	reader  io.Reader
	w       *httptest.ResponseRecorder
	read    bool
	flushed bool
}

func (b *watchedBody) Read(p []byte) (int, error) {
	if !b.read {
		b.read = true
		b.flushed = b.w.Flushed && b.w.Code == http.StatusOK
	}
	return b.reader.Read(p)
}

// GoHost's proxy waits only 10s for headers, and git answers a large push
// only when it has checked the whole pack, so the headers go first.
func TestRPCSendsHeadersBeforeGitReads(t *testing.T) {
	secrets := setupGit(t)
	postRepo(t, secrets["admin"], `{"name":"demo"}`)
	w := httptest.NewRecorder()
	body := &watchedBody{reader: strings.NewReader("0000"), w: w}
	r := httptest.NewRequest(http.MethodPost, "/demo.git/git-receive-pack", body)
	r.SetBasicAuth("git", secrets["pusher"])
	r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	routes().ServeHTTP(w, r)
	if !body.read || !body.flushed {
		t.Fatalf("read %t, headers sent first %t", body.read, body.flushed)
	}
	if w.Header().Get("Content-Type") != "application/x-git-receive-pack-result" {
		t.Errorf("content type %q", w.Header().Get("Content-Type"))
	}
}

func TestCappedReader(t *testing.T) {
	var zipped bytes.Buffer
	writer := gzip.NewWriter(&zipped)
	writer.Write(bytes.Repeat([]byte("a"), 1000))
	writer.Close()
	read := func(limit int64) error {
		unzipped, err := gzip.NewReader(bytes.NewReader(zipped.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(&cappedReader{reader: unzipped, left: limit})
		return err
	}
	if err := read(1000); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := read(999); !errors.Is(err, errTooLarge) {
		t.Errorf("past the limit: %v", err)
	}
}

// A real git client clones and pushes through the app, which runs this
// machine's git in place of the helper. httptest's server is on loopback.
func TestCloneAndPush(t *testing.T) {
	secrets := setupGit(t)
	if w := postRepo(t, secrets["admin"], `{"name":"team/demo"}`); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	postRepo(t, secrets["admin"], `{"name":"open","public":true}`)
	server := httptest.NewServer(routes())
	defer server.Close()
	remote := func(repo, secret string) string { return remoteURL(server, repo, secret) }
	run, must := localGit(t)

	work := t.TempDir()
	must(work, "init", "--quiet", "--initial-branch=main", "--object-format=sha256")
	os.WriteFile(filepath.Join(work, "README"), []byte("hello\n"), 0o644)
	// A megabyte that doesn't compress, so the push takes more than one
	// write.
	random := make([]byte, 1<<20)
	for i := range random {
		random[i] = byte(i*7919 ^ i>>3)
	}
	os.WriteFile(filepath.Join(work, "data.bin"), random, 0o644)
	must(work, "add", ".")
	must(work, "commit", "--quiet", "-m", "first")
	must(work, "push", "--quiet", remote("team/demo", secrets["admin"]), "main")

	clone := filepath.Join(t.TempDir(), "clone")
	must(t.TempDir(), "clone", "--quiet", remote("team/demo", secrets["admin"]), clone)
	got, _ := os.ReadFile(filepath.Join(clone, "README"))
	if string(got) != "hello\n" {
		t.Fatalf("the clone has %q", got)
	}

	os.WriteFile(filepath.Join(clone, "README"), []byte("again\n"), 0o644)
	must(clone, "commit", "--quiet", "-am", "second")
	output, err := run(clone, "push", "--quiet", remote("team/demo", secrets["reader"]), "main")
	if err == nil {
		t.Fatalf("a token that may only read pushed:\n%s", output)
	}
	must(clone, "push", "--quiet", remote("team/demo", secrets["admin"]), "main")
	must(work, "pull", "--quiet", remote("team/demo", secrets["admin"]), "main")
	got, _ = os.ReadFile(filepath.Join(work, "README"))
	if string(got) != "again\n" {
		t.Fatalf("the pull has %q", got)
	}
	must(dataDir, "--git-dir="+repoDir("team/demo"), "fsck", "--no-progress")

	_, err = run(t.TempDir(), "clone", "--quiet", remote("team/demo", ""), "anonymous")
	if err == nil {
		t.Fatal("a private repository was cloned without a token")
	}
	must(work, "push", "--quiet", remote("open", secrets["admin"]), "main")
	must(t.TempDir(), "clone", "--quiet", remote("open", ""), "public")
}

// remoteURL is the address of repo on server, signed in with secret when it
// isn't empty.
func remoteURL(server *httptest.Server, repo, secret string) string {
	u, _ := url.Parse(server.URL + "/" + repo + ".git")
	if secret != "" {
		u.User = url.UserPassword("git", secret)
	}
	return u.String()
}

// localGit returns functions that run this machine's git as a client would,
// with a home of its own: run returns git's output and error, and must stops
// the test if git fails.
func localGit(t *testing.T) (func(dir string, args ...string) (string, error), func(dir string, args ...string)) {
	home := t.TempDir()
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.Command(gitPath, args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"HOME=" + home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		}
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	must := func(dir string, args ...string) {
		t.Helper()
		output, err := run(dir, args...)
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
	}
	return run, must
}

// A repository takes pushes only from one of its own object format:
// sha256, the default, or sha1, as git can't mix the two.
func TestObjectFormats(t *testing.T) {
	secrets := setupGit(t)
	if w := postRepo(t, secrets["admin"], `{"name":"demo"}`); w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"object_format":"sha256"`) {
		t.Fatalf("create with the default: %d %s", w.Code, w.Body)
	}
	if w := postRepo(t, secrets["admin"], `{"name":"older","object_format":"sha1"}`); w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"object_format":"sha1"`) {
		t.Fatalf("create with sha1: %d %s", w.Code, w.Body)
	}
	server := httptest.NewServer(routes())
	defer server.Close()
	run, must := localGit(t)
	commit := func(format string) string {
		work := t.TempDir()
		must(work, "init", "--quiet", "--initial-branch=main", "--object-format="+format)
		os.WriteFile(filepath.Join(work, "README"), []byte(format+"\n"), 0o644)
		must(work, "add", ".")
		must(work, "commit", "--quiet", "-m", "first")
		return work
	}
	newer, older := commit("sha256"), commit("sha1")

	must(newer, "push", "--quiet", remoteURL(server, "demo", secrets["admin"]), "main")
	must(older, "push", "--quiet", remoteURL(server, "older", secrets["admin"]), "main")
	for _, push := range []struct{ work, repo string }{{newer, "older"}, {older, "demo"}} {
		output, err := run(push.work, "push", "--quiet", remoteURL(server, push.repo, secrets["admin"]), "main")
		if err == nil || !strings.Contains(output, "hash algorithm") {
			t.Fatalf("%s took a push of the other format: %v\n%s", push.repo, err, output)
		}
	}
	for repo, want := range map[string]string{"demo": "sha256", "older": "sha1"} {
		clone := filepath.Join(t.TempDir(), "clone")
		must(t.TempDir(), "clone", "--quiet", remoteURL(server, repo, secrets["admin"]), clone)
		format, _ := run(clone, "rev-parse", "--show-object-format")
		if strings.TrimSpace(format) != want {
			t.Fatalf("the clone of %s has the object format %q", repo, format)
		}
	}
}

func deleteRepo(secret, name string) *httptest.ResponseRecorder {
	return serve(http.MethodDelete, "/admin/repos/"+name, secret, nil, nil)
}

// Only an admin token deletes a repository, and only an empty one.
func TestDeleteRepo(t *testing.T) {
	secrets := setupGit(t)
	postRepo(t, secrets["admin"], `{"name":"team/empty"}`)
	postRepo(t, secrets["admin"], `{"name":"demo"}`)
	_, must := localGit(t)
	// demo has a tag, on an object of its own.
	blob := filepath.Join(t.TempDir(), "blob")
	os.WriteFile(blob, []byte("kept\n"), 0o644)
	cmd := exec.Command(gitPath, "--git-dir="+repoDir("demo"), "hash-object", "-w", blob)
	id, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	must(dataDir, "--git-dir="+repoDir("demo"), "update-ref", "refs/tags/kept", strings.TrimSpace(string(id)))

	if w := deleteRepo("", "team/empty"); w.Code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", w.Code)
	}
	if w := deleteRepo(secrets["pusher"], "team/empty"); w.Code != http.StatusForbidden {
		t.Fatalf("without the admin right: %d", w.Code)
	}
	for _, name := range []string{"missing", "Bad", "team/.new-0011", "a/b/c"} {
		if w := deleteRepo(secrets["admin"], name); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := deleteRepo(secrets["admin"], "demo"); w.Code != http.StatusConflict {
		t.Fatalf("a repository with a tag: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(repoDir("demo"), "refs", "tags", "kept")); err != nil {
		t.Fatalf("the refused delete didn't put demo back: %v", err)
	}
	if w := deleteRepo(secrets["admin"], "team/empty"); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(repoDir("team/empty")); !os.IsNotExist(err) {
		t.Fatalf("team/empty is still there: %v", err)
	}
	leftover, _ := filepath.Glob(filepath.Join(reposDir(), "*", ".delete-*"))
	top, _ := filepath.Glob(filepath.Join(reposDir(), ".delete-*"))
	if len(leftover)+len(top) != 0 {
		t.Errorf("left %v %v", leftover, top)
	}
	// The name is free again, for a repository of the other format.
	if w := postRepo(t, secrets["admin"], `{"name":"team/empty","object_format":"sha1"}`); w.Code != http.StatusCreated {
		t.Fatalf("create again: %d %s", w.Code, w.Body)
	}
}

// TestMain keeps the app's log lines out of the test's output.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}
