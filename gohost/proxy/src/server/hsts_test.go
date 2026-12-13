package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// appResponse is a RoundTripper that answers as the app would, with header.
type appResponse http.Header

func (h appResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header(h).Clone(), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

// proxied returns the HSTS headers a client gets from the app through the
// proxy, when the app sends header.
func proxied(t *testing.T, header http.Header) []string {
	t.Helper()
	proxy := Proxy("127.0.0.1:1")
	proxy.Transport = appResponse(header)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://ghost.example/", nil))
	return w.Result().Header.Values("Strict-Transport-Security")
}

// A node that serves a hostname adds HSTS to the app's responses, unless the
// app sent its own, and one that serves an IP address adds none.
func TestStrictTransport(t *testing.T) {
	t.Cleanup(func() { strictTransport.Store(false) })

	strictTransport.Store(false)
	got := proxied(t, http.Header{})
	if len(got) != 0 {
		t.Errorf("a node served by IP address sent HSTS %q", got)
	}

	strictTransport.Store(true)
	got = proxied(t, http.Header{})
	if len(got) != 1 || got[0] != StrictTransportSecurity {
		t.Errorf("a node served by hostname sent HSTS %q, want %q", got, StrictTransportSecurity)
	}

	own := "max-age=63072000; includeSubDomains; preload"
	got = proxied(t, http.Header{"Strict-Transport-Security": {own}})
	if len(got) != 1 || got[0] != own {
		t.Errorf("the app's own HSTS became %q, want %q", got, own)
	}
}
