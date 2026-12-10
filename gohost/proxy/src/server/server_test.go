package server

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxyForwardsToTheAppPort(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Host+" "+r.URL.Path+" "+r.Header.Get("X-Forwarded-Proto"))
	}))
	t.Cleanup(app.Close)

	proxy := Proxy(app.Listener.Addr().String(), false)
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
	proxy := Proxy("127.0.0.1:1", false)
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
