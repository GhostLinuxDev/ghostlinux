package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
)

func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", HandleHome)
	mux.HandleFunc("GET /style.css", HandleStyle)
	mux.HandleFunc("GET /raleway-latin.woff2", HandleFont)
	mux.HandleFunc("GET /ghost.svg", HandleGhost)
	mux.HandleFunc("GET /favicon.svg", HandleFavicon)
	mux.HandleFunc("GET /blog/recent-linux-cves", HandleLinuxCVEs)
	mux.HandleFunc("GET /blog/recent-go-cves", HandleGoCVEs)
	mux.Handle("GET /linux/cves", http.RedirectHandler("/blog/recent-linux-cves", http.StatusMovedPermanently))
	mux.HandleFunc("GET /health", HandleHealth)
	updates.Register(mux)
	return logRequests(mux)
}

// HandleHealth answers GoHost's health checks.
func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintln(w, "ok")
}

// logRequests logs each request but the health checks, which GoHost sends
// often.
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
			"status", recorder.status, "duration_ms", time.Since(start).Milliseconds())
	})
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
