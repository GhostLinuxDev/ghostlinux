package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/pages"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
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
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		slog.Info("http.request.completed", "method", r.Method, "path", r.URL.Path,
			"status", recorder.status, "duration_ms", time.Since(start).Milliseconds(),
			"referrer", referrerHost(r))
	})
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
