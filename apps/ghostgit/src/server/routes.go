package server

import (
	"fmt"
	"net/http"
)

// routes serves the health check, the admin routes that create a
// repository and delete an empty one, and git's smart HTTP protocol for
// every repository.
func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", HandleHealth)
	mux.HandleFunc("POST /admin/repos", HandleCreateRepo)
	mux.HandleFunc("DELETE /admin/repos/{name...}", HandleDeleteRepo)
	mux.HandleFunc("/", HandleGit)
	return logRequests(mux)
}

// HandleHealth answers GoHost's health check: 200 when the git helper ran at
// start and the volume holds the repositories, and 503 with the reason when
// not, which fails a deploy.
func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	version, err := gitState()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "the git helper at %s does not run: %v\n", gitPath, err)
		return
	}
	err = storageState()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "the repositories can't be stored: %v\n", err)
		return
	}
	fmt.Fprintf(w, "ok: %s\n", version)
}
