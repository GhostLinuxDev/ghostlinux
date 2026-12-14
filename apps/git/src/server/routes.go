package server

import (
	"fmt"
	"net/http"
)

// routes serves the health check and nothing else yet. Every other path is
// a 404, so the app holds no repository open to the public before it has
// accounts.
func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", HandleHealth)
	return mux
}

// HandleHealth answers GoHost's health check: 200 when the git helper ran at
// start, and 503 with the reason when it did not, which fails a deploy.
func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	version, err := gitState()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "the git helper at %s does not run: %v\n", gitPath, err)
		return
	}
	fmt.Fprintf(w, "ok: %s\n", version)
}
