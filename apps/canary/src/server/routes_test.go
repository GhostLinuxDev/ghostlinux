package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRoutes(t *testing.T) {
	info := appInfo{Hostname: "ghost-test", IP: "10.0.2.15", AppVersion: "abc123"}
	previous := homeInfo
	homeInfo = info
	t.Cleanup(func() { homeInfo = previous })
	handler := routes()

	for _, path := range []string{"/health", "/healthz"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || w.Body.String() != "ok\n" {
			t.Errorf("GET %s = %d %q, want 200 \"ok\\n\"", path, w.Code, w.Body.String())
		}
	}

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var got appInfo
	err := json.NewDecoder(w.Body).Decode(&got)
	// The root is described afresh for each request.
	info.Root = describeRoot()
	if err != nil || w.Code != http.StatusOK || got != info {
		t.Errorf("GET / = %d %+v (%v), want 200 %+v", w.Code, got, err, info)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("GET /missing = %d, want 404", w.Code)
	}
}

func TestFirstIPv4SkipsLoopbackAndIPv6(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("10.0.2.15"), Mask: net.CIDRMask(24, 32)},
	}
	if got := firstIPv4(addrs); got != "10.0.2.15" {
		t.Errorf("firstIPv4 = %q, want 10.0.2.15", got)
	}
	if got := firstIPv4(addrs[:2]); got != "" {
		t.Errorf("firstIPv4 without a usable address = %q, want empty", got)
	}
}
