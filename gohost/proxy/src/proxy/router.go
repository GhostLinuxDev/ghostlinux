package proxy

import (
	"net/http"
	"net/http/httputil"
	"sync/atomic"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

type backend struct {
	target route.Target
	proxy  *httputil.ReverseProxy
}

type router struct {
	current atomic.Pointer[backend]
}

// Only init can write this pipe. Lose the route immediately if it breaks.
func (r *router) read(input *route.Reader) error {
	t, err := input.Read()
	r.replace(t)
	return err
}

func (r *router) replace(t route.Target) {
	if old := r.current.Load(); old != nil && old.target == t {
		return
	}
	var next *backend
	if t.Port != 0 {
		next = &backend{t, server.Proxy(t.Address())}
	}
	if old := r.current.Swap(next); old != nil {
		if transport, ok := old.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
}

// A request keeps the same release from the first size check through forwarding.
func (r *router) lookup() (http.Handler, route.Limits) {
	if b := r.current.Load(); b != nil {
		return b.proxy, b.target.Limits
	}
	return http.HandlerFunc(unavailable), route.Limits{}
}

func unavailable(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "app unavailable", http.StatusServiceUnavailable)
}

// Loopback event delivery on port 80 bypasses the public guard.
func (r *router) serveLocal(w http.ResponseWriter, req *http.Request) {
	app, _ := r.lookup()
	app.ServeHTTP(w, req)
}
