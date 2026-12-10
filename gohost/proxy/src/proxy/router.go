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
	inFlight map[string]int
	proxies  map[string]*httputil.ReverseProxy
}

func newRouter(fromIngress bool, drained func(string)) *router {
	return &router{
		proxy: func(address string) *httputil.ReverseProxy {
			return server.Proxy(address, fromIngress)
		},
		drained:  drained,
		inFlight: map[string]int{},
		proxies:  map[string]*httputil.ReverseProxy{},
	}
}

// route sends new requests to address, or answers them with 503 when it is
// "".
func (r *router) route(address string) {
	r.mu.Lock()
	previous := r.current
	r.current = address
	finished := previous != "" && previous != address && r.inFlight[previous] == 0
	if finished {
		r.forget(previous)
	}
	r.mu.Unlock()
	if finished {
		r.drained(previous)
	}
}

func (r *router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	address := r.current
	if address == "" {
		r.mu.Unlock()
		http.Error(w, "app unavailable", http.StatusServiceUnavailable)
		return
	}
	r.inFlight[address]++
	proxy := r.proxies[address]
	if proxy == nil {
		proxy = r.proxy(address)
		r.proxies[address] = proxy
	}
	r.mu.Unlock()
	defer r.done(address)
	proxy.ServeHTTP(w, req)
}

// done counts a finished request to address.
func (r *router) done(address string) {
	r.mu.Lock()
	r.inFlight[address]--
	finished := false
	if r.inFlight[address] <= 0 {
		delete(r.inFlight, address)
		finished = address != r.current
		if finished {
			r.forget(address)
		}
	}
	r.mu.Unlock()
	if finished {
		r.drained(address)
	}
}

// forget closes the idle connections to a release that is no longer
// current. The caller holds mu.
func (r *router) forget(address string) {
	proxy := r.proxies[address]
	if proxy == nil {
		return
	}
	transport, ok := proxy.Transport.(*http.Transport)
	if ok {
		transport.CloseIdleConnections()
	}
	delete(r.proxies, address)
}
