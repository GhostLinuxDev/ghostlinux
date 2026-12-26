package proxy

import (
	"context"
	"net/http"
	"net/http/httputil"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

type router struct {
	current atomic.Pointer[httputil.ReverseProxy]
	target  route.Target
}

func (r *router) watch(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.refresh(route.Directory)
		}
	}
}

// A missing or malformed file closes the route. Existing requests keep
// their handler until they return or the old process exits.
func (r *router) refresh(dir string) {
	t, _ := route.Read(dir)
	if t == r.target {
		return
	}
	r.target = t
	var next *httputil.ReverseProxy
	if t.Port != 0 {
		next = server.Proxy(t.Address())
	}
	server.SetLimits(t.Limits)
	old := r.current.Swap(next)
	if old != nil {
		if transport, ok := old.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
}

func (r *router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h := r.current.Load()
	if h == nil {
		http.Error(w, "app unavailable", http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, req)
}
