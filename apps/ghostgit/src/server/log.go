package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// requestLog is what a handler learns about a request for its log line: the
// token's name, never the token, and the repository.
type requestLog struct {
	token, repo, service string
}

type requestLogKey struct{}

func noteToken(r *http.Request, name string) {
	entry, ok := r.Context().Value(requestLogKey{}).(*requestLog)
	if ok {
		entry.token = name
	}
}

func noteRepo(r *http.Request, repo, service string) {
	entry, ok := r.Context().Value(requestLogKey{}).(*requestLog)
	if ok {
		entry.repo, entry.service = repo, service
	}
}

// statusWriter keeps the status a handler answers with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the server's own writer, to
// flush and to read while writing.
func (s *statusWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// logRequests logs a line for each request but the health check's. It logs
// no header, so no token.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		entry := &requestLog{}
		writer := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(writer, r.WithContext(context.WithValue(r.Context(), requestLogKey{}, entry)))
		slog.Info("request",
			"method", r.Method, "path", r.URL.Path, "status", writer.status,
			"duration_ns", time.Since(start).Nanoseconds(), "client", clientKey(r),
			"token", entry.token, "repo", entry.repo, "service", entry.service)
	})
}
