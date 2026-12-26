package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// redirectHost is the hostname GoHost serves HTTPS for.
var redirectHost string

var redirectFrom []string

// Local event delivery bypasses redirects.
var redirectLocal http.Handler

// SetupRedirect serves HTTP redirects on port 80. An optional loopback handler
// lets GoHost post events to its own app.
func SetupRedirect(host string, redirects []string, local http.Handler) *http.Server {
	redirectHost, redirectFrom, redirectLocal = host, redirects, local
	// No mux: it would answer some paths with a redirect of its own.
	return &http.Server{
		Handler:           http.HandlerFunc(HandleRedirect),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

// HandleRedirect preserves path and query for GET and HEAD on known hosts. Always
// use the configured HTTPS destination. Only local requests may reach the optional
// app handler.
func HandleRedirect(w http.ResponseWriter, r *http.Request) {
	if redirectLocal != nil && fromLoopback(r) {
		redirectLocal.ServeHTTP(w, r)
		return
	}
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

// Anyone can trigger these events, so throttle them node-wide.
var refusedEvents = ratelimit.New(1, time.Minute)

// Proxy events go to the console. Only the manager has log credentials.
var sendEvent = events.Send

// Flag possible HTTP misconfiguration without reading headers or bodies that may
// contain plaintext credentials.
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
		Message: "Refused a request over plain HTTP",
		Status:  http.StatusMethodNotAllowed,
		// No query, which may hold a secret.
		URL:        "http://" + strings.ToLower(host) + path,
		Attributes: events.Attributes(map[string]any{"method": r.Method, "remote": remote}),
	})
}

// Redirect aliases for every method, preserving path and query.
func redirectNames(host string, names []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !named(names, requestHost(r)) {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, onHost(host, r), http.StatusPermanentRedirect)
	})
}

// The IPv4 listener relies on the kernel dropping spoofed loopback sources.
func fromLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
