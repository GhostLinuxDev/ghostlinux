package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"sync/atomic"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

type router struct {
	current atomic.Pointer[httputil.ReverseProxy]
	target  route.Target
}

// Only init can write this pipe. Lose the route immediately if it breaks.
func (r *router) read(input *json.Decoder) error {
	var t route.Target
	err := input.Decode(&t)
	if err == nil {
		err = t.Validate()
	}
	if err != nil {
		t = route.Target{}
	}
	r.replace(t)
	return err
}

func (r *router) replace(t route.Target) {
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
