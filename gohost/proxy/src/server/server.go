// Package server holds the proxy's servers for ports 443 and 80: their
// limits, the guard every request passes and the proxy to the app.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
	"golang.org/x/crypto/acme"
)

// The limits on one request to port 443. They are a ceiling: an app's own
// server may allow less, and allows more only by asking for it in its
// ghost.json, which replaces ReadTimeout and WriteTimeout with one timeout.
// Each covers a whole request or response and does not start again while
// data is moving, so they also bound the largest upload and download. A
// connection upgraded to a WebSocket has no limit.
const (
	// headerTimeout is how long a client has to send a request's headers, and
	// to finish the TLS handshake.
	headerTimeout = 5 * time.Second
	// ReadTimeout is how long a client has to send a whole request.
	ReadTimeout = 5 * time.Minute
	// WriteTimeout is how long a response may take, counted from when the
	// request's headers arrived. It is longer than ReadTimeout so that a slow
	// upload still leaves time for the answer.
	WriteTimeout = 10 * time.Minute
	// idleTimeout is how long a connection may wait for its next request.
	idleTimeout = 90 * time.Second
	// maxHeaderBytes bounds a request's headers. Go's default is 1 MiB.
	maxHeaderBytes = 64 << 10
)

// limit sets the limits every server on port 443 shares.
func limit(server *http.Server) *http.Server {
	server.ReadHeaderTimeout = headerTimeout
	server.ReadTimeout = ReadTimeout
	server.WriteTimeout = WriteTimeout
	server.IdleTimeout = idleTimeout
	server.MaxHeaderBytes = maxHeaderBytes
	server.ErrorLog = handshakes.ErrorLog("https")
	return server
}

// Setup returns the public HTTPS server for host, which serves the
// certificates that certificate returns for each connection: for a hostname,
// GoHost's Let's Encrypt certificates, and for an IP address, which cannot
// have one, the node's own. Requests for one of redirects, which are
// hostnames too, are sent to host and never reach handler. Every request
// first passes the guard, which refuses scanners and floods.
func Setup(host string, redirects []string, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), handler http.Handler) (*http.Server, error) {
	if certificate == nil {
		return nil, errors.New("the node has no certificate to serve")
	}
	// TLS 1.3 only: its key exchange is post-quantum, X25519MLKEM768, and an
	// attacker cannot push a client down to an older version.
	config := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certificate}
	if net.ParseIP(host) != nil {
		log.Printf("Proxy HTTPS: using the node's own certificate for %s", host)
	} else {
		// Let's Encrypt checks that the node holds the name with a
		// tls-alpn-01 challenge on this port.
		config.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
		strictTransport.Store(true)
		if len(redirects) != 0 {
			handler = redirectNames(host, redirects, handler)
		}
	}

	return limit(&http.Server{Handler: guard(handler), TLSConfig: config}), nil
}

// StrictTransportSecurity is the HSTS header the proxy adds to the app's
// responses for a hostname, telling browsers to use only HTTPS for it for a
// year. It leaves out includeSubDomains, as the node cannot know whether the
// domain's other names serve HTTPS, and preload, which only the domain's
// owner can choose. An app that sends the header itself, with those or a
// max-age of 0, keeps its own.
const StrictTransportSecurity = "max-age=31536000"

// strictTransport is set when the node serves a hostname, which browsers
// keep HSTS for. They ignore it for an IP address.
var strictTransport atomic.Bool

// Proxy forwards requests to the app listening at address, on a loopback
// port. The proxy faces the client itself, so it sets the forwarding headers
// and ignores any the client sent.
func Proxy(address string) *httputil.ReverseProxy {
	upstream := &url.URL{Scheme: "http", Host: "app"}
	debug := os.Getenv("GOHOST_APP_DEBUG") == "1"
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			if debug {
				log.Printf("Proxy HTTPS: forwarding %q request over %s", r.In.Method, r.In.Proto)
			}
			r.SetURL(upstream)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		Transport:      Transport(address),
		ModifyResponse: addStrictTransport,
		ErrorHandler:   HandleAppError,
	}
}

// addStrictTransport adds the HSTS header to a response from the app, on a
// node that serves a hostname, unless the app sent its own.
func addStrictTransport(response *http.Response) error {
	if strictTransport.Load() && response.Header.Get("Strict-Transport-Security") == "" {
		response.Header.Set("Strict-Transport-Security", StrictTransportSecurity)
	}
	return nil
}

// HandleAppError answers a request the app did not, as a release that is
// starting or has crashed does not, with 502, and logs why.
func HandleAppError(w http.ResponseWriter, r *http.Request, err error) {
	if !errors.Is(err, context.Canceled) {
		log.Printf("Proxy HTTPS: the app did not answer a %q request: %v", r.Method, err)
	}
	w.WriteHeader(http.StatusBadGateway)
}

// MaxAppConnections is how many connections the proxy opens to one app process.
// A client can send many requests at once on one HTTP/2 connection, so the
// limit on clients does not bound these. A request past the limit waits for
// a connection to come free.
const MaxAppConnections = MaxConnections

// Transport reaches the app at address, whatever host a request names.
func Transport(address string) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
		// Every request names the same host, so this is the limit for the app.
		MaxConnsPerHost:       MaxAppConnections,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
}
