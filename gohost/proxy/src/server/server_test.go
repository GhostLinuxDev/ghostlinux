package server

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"
)

func TestServerErrorLog(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	server := limit(&http.Server{})
	server.ErrorLog.Print("http: TLS handshake error from 192.0.2.1:1000: EOF")
	server.ErrorLog.Print("http: panic serving 192.0.2.2:2000: boom")
	if strings.Contains(logged.String(), "EOF") || !strings.Contains(logged.String(), "panic serving") {
		t.Fatalf("unexpected server log: %q", logged.String())
	}
}

func TestProxyForwardsToTheAppPort(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Host+" "+r.URL.Path+" "+r.Header.Get("X-Forwarded-Proto"))
	}))
	t.Cleanup(app.Close)

	proxy := Proxy(app.Listener.Addr().String())
	t.Cleanup(proxy.Transport.(*http.Transport).CloseIdleConnections)
	request := httptest.NewRequest(http.MethodGet, "https://ghost.example/health", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, request)

	if want := "ghost.example /health https"; w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("proxy response = %d %q, want 200 %q", w.Code, w.Body.String(), want)
	}
}

func TestProxyReportsMissingApp(t *testing.T) {
	// Nothing listens on port 1.
	proxy := Proxy("127.0.0.1:1")
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/secret%0apath", nil))
	if w.Code != http.StatusBadGateway {
		t.Errorf("proxy to a missing socket = %d, want 502", w.Code)
	}
	line := logged.String()
	if !strings.Contains(line, "Proxy HTTPS: the app did not answer a \"GET\" request") || strings.Contains(line, "path") {
		t.Errorf("logged %q", line)
	}
}

// The proxy faces the client, so it ignores what the client claims to be
// forwarding for.
func TestForwardedHeaders(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "https://app.test/", nil)
	in.Header.Set("X-Forwarded-For", "203.0.113.9")
	out := in.Clone(in.Context())
	out.Header.Del("X-Forwarded-For")
	Proxy("127.0.0.1:1").Rewrite(&httputil.ProxyRequest{In: in, Out: out})
	got := out.Header.Get("X-Forwarded-For")
	if got != "192.0.2.1" {
		t.Errorf("X-Forwarded-For = %q, want the client's own address, 192.0.2.1", got)
	}
}
