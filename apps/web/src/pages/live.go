package pages

import (
	"io/fs"
	"net/http"
	"sync"
)

// Live reloads pages on each request and displays render errors. It serializes
// requests and is for local development only.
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
