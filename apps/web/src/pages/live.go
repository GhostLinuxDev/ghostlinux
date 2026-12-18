package pages

import (
	"io/fs"
	"net/http"
	"sync"
)

// Live reads the pages from files again before each request to next, so that
// an edit shows when the browser reloads. It shows the error of a page that
// doesn't render. It serves one request at a time, and is only for running
// the site locally.
func Live(files fs.FS, next http.Handler) http.Handler {
	var lock sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		err := Configure(files)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(uncached{w}, r)
	})
}

// uncached tells the browser to keep no copy of a response.
type uncached struct {
	http.ResponseWriter
}

func (w uncached) Write(b []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	return w.ResponseWriter.Write(b)
}
