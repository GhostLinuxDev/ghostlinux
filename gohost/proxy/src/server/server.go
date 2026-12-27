// Package server guards and proxies HTTP and HTTPS requests to the app.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"

	"golang.org/x/crypto/acme"
)

// Port 443 deadlines cover entire transfers, regardless of progress. Apps can
// request one override for both in ghost.json. Upgraded WebSockets are exempt.
const (
	// headerTimeout also covers the TLS handshake.
	headerTimeout = 5 * time.Second
	// ReadTimeout is how long a client has to send a whole request.
	ReadTimeout = 5 * time.Minute
	// WriteTimeout starts after headers and must leave time to reply after a
	// slow upload.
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
	server.ErrorLog = log.New(serverErrorLog{}, "", 0)
	return server
}

// Keep routine TLS failures on the public port out of the console.
type serverErrorLog struct{}

func (serverErrorLog) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(p, []byte("http: TLS handshake error from ")) {
		log.Print(string(p))
	}
	return len(p), nil
}

// Setup serves the public hostname and redirects its alternate names.
func Setup(host string, redirects []string, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), lookup func() (http.Handler, route.Limits)) (*http.Server, error) {
	if host == "" || net.ParseIP(host) != nil {
		return nil, errors.New("public HTTPS requires a hostname")
	}
	if certificate == nil {
		return nil, errors.New("the node has no certificate to serve")
	}
	// Require TLS 1.3 to prevent version downgrade.
	config := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certificate}
	// Let's Encrypt uses TLS-ALPN-01 on this listener.
	config.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
	return limit(&http.Server{Handler: guard(host, redirects, lookup), TLSConfig: config}), nil
}

// StrictTransportSecurity defaults hostname responses to one year of HSTS. Leave
// subdomains and preload to the domain owner and preserve app headers, including
// max-age=0.
const StrictTransportSecurity = "max-age=31536000"

// Proxy forwards to loopback and replaces client-supplied forwarding headers.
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

func addStrictTransport(response *http.Response) error {
	if response.Header.Get("Strict-Transport-Security") == "" {
		response.Header.Set("Strict-Transport-Security", StrictTransportSecurity)
	}
	return nil
}

// HandleAppError logs the upstream failure and returns 502.
func HandleAppError(w http.ResponseWriter, r *http.Request, err error) {
	if !errors.Is(err, context.Canceled) {
		log.Printf("Proxy HTTPS: the app did not answer a %q request: %v", r.Method, err)
	}
	w.WriteHeader(http.StatusBadGateway)
}

// MaxAppConnections bounds upstream concurrency separately because HTTP/2
// multiplexes requests. Excess requests wait.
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
