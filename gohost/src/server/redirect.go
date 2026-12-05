package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// redirectHost is the hostname or IP address GoHost serves HTTPS for.
var redirectHost string

// redirectFrom holds the other hostnames that reach the node, which are all
// sent to redirectHost.
var redirectFrom []string

// SetupRedirect returns the plain HTTP server for port 80. It only redirects
// requests for host, or for one of redirects, to host over HTTPS.
func SetupRedirect(host string, redirects []string) *http.Server {
	redirectHost, redirectFrom = host, redirects
	// No mux: it would answer some paths with a redirect of its own.
	return &http.Server{
		Handler:           http.HandlerFunc(HandleRedirect),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

// HandleRedirect answers plain HTTP. It sends GET and HEAD requests for the
// configured host, or for a hostname redirected to it, to the same path and
// query on that host over HTTPS, and never forwards a request to the app. The
// destination is built from the configured host, not from what the client
// sent, and uses port 443.
func HandleRedirect(w http.ResponseWriter, r *http.Request) {
	host := requestHost(r)
	if !strings.EqualFold(host, redirectHost) && !named(redirectFrom, host) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		reportRefused(r, host)
		w.Header().Set("Allow", "GET, HEAD")
		// The address is the configured one, not what the client sent.
		reason := fmt.Sprintf("%s over plain HTTP is not allowed. Use https://%s", r.Method, redirectHost)
		http.Error(w, reason, http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, onHost(redirectHost, r), http.StatusPermanentRedirect)
}

// refusedEvents limits the events for refused requests to one a minute for
// the whole node, since anyone can send such requests to port 80.
var refusedEvents = ratelimit.New(1, time.Minute)

// sendEvent is replaced in tests.
var sendEvent = events.Send

// reportRefused sends an event for a request that was refused for its method,
// which is most often a client set up with http:// in place of https://, whose
// requests are all lost. It names where the request came from, and reads no
// header or body: a key that arrived unencrypted is not looked at.
func reportRefused(r *http.Request, host string) {
	if refusedEvents.Check("", time.Now()) != 0 {
		return
	}
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}
	sendEvent(events.Event{
		Level:   events.LevelWarn,
		Event:   "gohost.plain_http_refused",
		Message: "Refused a request over plain HTTP, which a client must send over HTTPS",
		Status:  http.StatusMethodNotAllowed,
		// No query, which may hold a secret.
		URL:        "http://" + strings.ToLower(host) + path,
		Attributes: events.Attributes(map[string]any{"method": r.Method, "remote": remote}),
	})
}

// redirectNames answers HTTPS requests for one of names with a redirect to
// the same path and query on host, whatever the method, and passes every
// other request to next.
func redirectNames(host string, names []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !named(names, requestHost(r)) {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, onHost(host, r), http.StatusPermanentRedirect)
	})
}

// requestHost returns the host a request names, without any port.
func requestHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		return r.Host
	}
	return host
}

// named reports whether host is one of names, whatever its case.
func named(names []string, host string) bool {
	for _, name := range names {
		if strings.EqualFold(name, host) {
			return true
		}
	}
	return false
}

// onHost returns the address of a request's path and query on host, over
// HTTPS.
func onHost(host string, r *http.Request) string {
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	target := "https://" + host + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	return target
}
