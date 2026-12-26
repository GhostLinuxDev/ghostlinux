package proxy

import (
	"net/http"
	"net/http/httputil"
	"sync"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
)

// router sends each request to the release GoHost last named, and says when
// a release it has moved away from has no request left, so GoHost can stop
// it.
type router struct {
	// proxy returns the handler for a release's address.
	proxy func(address string) *httputil.ReverseProxy
	// drained is called, without mu, once no request is left with an
	// address that is no longer current.
	drained func(address string)

	mu       sync.Mutex
	current  string
	backends map[string]*backend
}

type backend struct {
	proxy    *httputil.ReverseProxy
	inFlight int
}

func newRouter(drained func(string)) *router {
	return &router{proxy: server.Proxy, drained: drained, backends: make(map[string]*backend)}
}

// route sends new requests to address, or answers them with 503 when it is empty.
func (r *router) route(address string) {
	r.mu.Lock()
	previous := r.current
	r.current = address
	r.finish(previous, r.backends[previous])
}

func (r *router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	address := r.current
	if address == "" {
		r.mu.Unlock()
		http.Error(w, "app unavailable", http.StatusServiceUnavailable)
		return
	}
	b := r.backends[address]
	if b == nil {
		b = &backend{proxy: r.proxy(address)}
		r.backends[address] = b
	}
	b.inFlight++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		b.inFlight--
		r.finish(address, b)
	}()
	b.proxy.ServeHTTP(w, req)
}

// finish releases mu and retires an old address after its last request.
// An address may be replaced before it receives its first request.
func (r *router) finish(address string, b *backend) {
	if address == "" || address == r.current || b != nil && b.inFlight > 0 {
		r.mu.Unlock()
		return
	}
	delete(r.backends, address)
	r.mu.Unlock()
	if b != nil {
		if transport, ok := b.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
	r.drained(address)
}
