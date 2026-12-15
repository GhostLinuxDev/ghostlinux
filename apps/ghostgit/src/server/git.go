package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
)

// git is what the helper said when the app started, which the health check
// reports.
var git struct {
	mu      sync.Mutex
	version string
	err     error
}

// setGit records the helper's version, or why it did not run.
func setGit(version string, err error) {
	git.mu.Lock()
	defer git.mu.Unlock()
	git.version, git.err = version, err
}

// gitState returns the helper's version, or why it did not run.
func gitState() (string, error) {
	git.mu.Lock()
	defer git.mu.Unlock()
	return git.version, git.err
}

// gitVersion runs the helper at path with an empty environment and returns
// the version it prints, such as "git version 2.56.1".
func gitVersion(ctx context.Context, path string) (string, error) {
	cmd := exec.CommandContext(ctx, path, "version")
	// Nothing of the app's own environment reaches git.
	cmd.Env = []string{}
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	version, _, _ := strings.Cut(string(output), "\n")
	if !strings.HasPrefix(version, "git version ") {
		return "", errors.New("the helper did not print a git version")
	}
	return version, nil
}

// gitCommand runs the helper with args and an environment of its own:
// nothing of the app's reaches git. protocol is the client's Git-Protocol
// header, already checked, or empty.
func gitCommand(ctx context.Context, protocol string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, gitPath, args...)
	cmd.Env = []string{
		"GIT_EXEC_PATH=" + execPath,
		"HOME=" + homeDir(),
		"GIT_CONFIG_NOSYSTEM=1",
	}
	if protocol != "" {
		cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+protocol)
	}
	// Once the request ends git is killed, and its output is not waited for
	// long after.
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// The paths of git's smart HTTP protocol, after a repository's path.
const (
	infoRefs    = "/info/refs"
	uploadPack  = "/git-upload-pack"
	receivePack = "/git-receive-pack"
)

// parseGitPath splits a request's path into the repository's name and the
// rest, one of the paths above. The name may end in .git, as remotes'
// URLs usually do.
func parseGitPath(path string) (repo, action string, ok bool) {
	for _, action := range []string{infoRefs, uploadPack, receivePack} {
		rest, found := strings.CutSuffix(path, action)
		if !found {
			continue
		}
		repo = strings.TrimSuffix(strings.TrimPrefix(rest, "/"), ".git")
		if !tokens.ValidRepo(repo) {
			return "", "", false
		}
		return repo, action, true
	}
	return "", "", false
}

// repoDir is the folder that holds a repository with a valid name.
func repoDir(repo string) string {
	return filepath.Join(reposDir(), repo+".git")
}

// isPublic reports whether a repository may be read without a token. It
// uses git's own mark for that, the file git daemon looks for.
func isPublic(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "git-daemon-export-ok"))
	return err == nil
}

// protocolPattern is what the Git-Protocol header may hold to be passed to
// git, such as "version=2".
var protocolPattern = regexp.MustCompile(`^[A-Za-z0-9=:._-]{1,64}$`)

// HandleGit serves git's smart HTTP protocol: the list of refs, a fetch and
// a push, for a repository the request may use. Every other path is a 404,
// including git's dumb protocol.
func HandleGit(w http.ResponseWriter, r *http.Request) {
	repo, action, ok := parseGitPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	service := strings.TrimPrefix(action, "/")
	if action == infoRefs {
		service = r.URL.Query().Get("service")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	} else if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if service != "git-upload-pack" && service != "git-receive-pack" {
		http.Error(w, "only git's smart HTTP protocol is served", http.StatusForbidden)
		return
	}
	noteRepo(r, repo, service)

	token, signedIn, ok := identify(w, r)
	if !ok {
		return
	}
	dir := repoDir(repo)
	push := service == "git-receive-pack"
	allowed := signedIn && token.CanRead(repo) || !push && isPublic(dir)
	if push {
		allowed = signedIn && token.CanPush(repo)
	}
	if !allowed {
		switch {
		case !signedIn:
			challenge(w)
		case push && token.CanRead(repo):
			http.Error(w, "this token may not push to "+repo, http.StatusForbidden)
		default:
			// A repository the token may not read is not said to exist.
			http.NotFound(w, r)
		}
		return
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		http.NotFound(w, r)
		return
	}

	protocol := r.Header.Get("Git-Protocol")
	if protocol != "" && !protocolPattern.MatchString(protocol) {
		protocol = ""
	}
	w.Header().Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
	w.Header().Set("Expires", "Fri, 01 Jan 1980 00:00:00 GMT")
	w.Header().Set("Pragma", "no-cache")
	if action == infoRefs {
		advertise(w, r, dir, service, protocol)
		return
	}
	serveRPC(w, r, dir, service, protocol)
}

// advertise answers info/refs with the refs git lists, after the line naming
// the service that protocol v0 and v1 begin with.
func advertise(w http.ResponseWriter, r *http.Request, dir, service, protocol string) {
	cmd := gitCommand(r.Context(), protocol, strings.TrimPrefix(service, "git-"), "--stateless-rpc", "--advertise-refs", dir)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buffer: &stderr, limit: 4096}
	output, err := cmd.Output()
	if err != nil {
		slog.Error("git failed to list refs", "dir", dir, "service", service, "error", err.Error(), "stderr", stderr.String())
		http.Error(w, "git failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
	if !isVersion2(protocol) {
		fmt.Fprint(w, pktLine("# service="+service+"\n"), "0000")
	}
	w.Write(output)
}

// isVersion2 reports whether a Git-Protocol header asks for protocol v2.
func isVersion2(protocol string) bool {
	for _, field := range strings.Split(protocol, ":") {
		if field == "version=2" {
			return true
		}
	}
	return false
}

// pktLine frames s as one of git's pkt-lines.
func pktLine(s string) string {
	return fmt.Sprintf("%04x%s", len(s)+4, s)
}

// serveRPC runs a fetch or a push: the request's body goes to git, and git's
// output to the response, neither held in memory.
func serveRPC(w http.ResponseWriter, r *http.Request, dir, service, protocol string) {
	if r.Header.Get("Content-Type") != "application/x-"+service+"-request" {
		http.Error(w, "the content type is not git's", http.StatusUnsupportedMediaType)
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	if r.Header.Get("Content-Encoding") == "gzip" {
		unzipped, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "the body is not gzip", http.StatusBadRequest)
			return
		}
		defer unzipped.Close()
		body = &cappedReader{reader: unzipped, left: maxRequestBytes}
	}

	select {
	case gitSlots <- struct{}{}:
		defer func() { <-gitSlots }()
	case <-r.Context().Done():
		return
	}

	// git may write progress while it still reads, which an HTTP/1 server
	// allows only when asked. A test's recorder can't, which is fine.
	controller := http.NewResponseController(w)
	controller.EnableFullDuplex()

	// Send the headers before git runs, as git http-backend does. A push
	// writes nothing until git has read and checked the whole pack, which for
	// a large one takes longer than GoHost's proxy waits for headers. If git
	// fails after this, the client sees a result cut short and says so.
	w.Header().Set("Content-Type", "application/x-"+service+"-result")
	w.WriteHeader(http.StatusOK)
	controller.Flush()

	cmd := gitCommand(r.Context(), protocol, strings.TrimPrefix(service, "git-"), "--stateless-rpc", dir)
	cmd.Stdin = body
	cmd.Stdout = &flushWriter{w: w}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buffer: &stderr, limit: 4096}
	err := cmd.Run()
	if err != nil {
		slog.Error("git failed", "dir", dir, "service", service, "error", err.Error(), "stderr", stderr.String())
	}
}

// flushWriter sends each write to the client at once, so that a long fetch
// or push shows git's progress.
type flushWriter struct {
	w http.ResponseWriter
}

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		return n, err
	}
	http.NewResponseController(f.w).Flush()
	return n, nil
}

// cappedReader reads at most left bytes from reader, and fails rather than
// stopping short, so that a gzip body can't grow past the limit unseen.
type cappedReader struct {
	reader io.Reader
	left   int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		n, err := c.reader.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.reader.Read(p)
	c.left -= int64(n)
	return n, err
}

// limitedBuffer keeps the first limit bytes written to it, for a log line.
type limitedBuffer struct {
	buffer *bytes.Buffer
	limit  int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := l.limit - l.buffer.Len()
	if room > 0 {
		l.buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
