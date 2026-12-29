package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/pages"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
)

func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", HandleHealth)
	pages.Register(mux)
	updates.Register(mux)
	return logRequests(mux)
}

// HandleHealth answers GoHost's health checks.
func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintln(w, "ok")
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !shouldLog(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		events.Send(requestEvent(r, recorder.status, time.Since(start)))
	})
}

// shouldLog reports whether path should be logged to louderlogs
// we don't bother logging assets, update files, or health checks.
func shouldLog(path string) bool {
	return path == "/" || strings.HasPrefix(path, "/blog")
}

// requestEvent leaves out the client's address and the query.
func requestEvent(r *http.Request, status int, taken time.Duration) events.Event {
	return events.Event{
		Event:   "http.request.completed",
		Message: "HTTP request completed",
		Status:  status,
		Attributes: events.Attributes(map[string]any{
			"method":      r.Method,
			"path":        shorten(r.URL.Path),
			"duration_ms": taken.Milliseconds(),
			"referrer":    shorten(referrerHost(r)),
			"user_agent":  shorten(r.UserAgent()),
		}),
	}
}

// shorten stops a client's long header or path making a batch too big to accept.
func shorten(s string) string {
	return strings.ToValidUTF8(s[:min(len(s), 500)], "")
}

// referrerHost returns only the hostname of the page that linked here, as the
// rest of its address can hold private details. It is empty if there is none.
func referrerHost(r *http.Request) string {
	u, err := url.Parse(r.Referer())
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// statusRecorder keeps the status a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}
