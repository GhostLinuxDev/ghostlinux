package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRoutes(t *testing.T) {
	info := appInfo{Hostname: "ghost-test", IP: "10.0.2.15", AppVersion: "abc123"}
	previous := homeInfo
	homeInfo = info
	t.Cleanup(func() { homeInfo = previous })
	handler := routes()

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	if w.Code != http.StatusOK || w.Body.String() != "ok\n" {
		t.Errorf("GET /health = %d %q, want 200 \"ok\\n\"", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/info", nil))
	var got appInfo
	err := json.NewDecoder(w.Body).Decode(&got)
	// The root is described afresh for each request.
	info.Root = describeRoot()
	if err != nil || w.Code != http.StatusOK || got != info {
		t.Errorf("GET /info = %d %+v (%v), want 200 %+v", w.Code, got, err, info)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "GhostLinux") || !strings.Contains(body, "ghost-test") {
		t.Errorf("GET / = %d %q, want 200 with the gopher's sign and the hostname", w.Code, body)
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

// TestFormatMemory checks the memory line's figures, and that Kernel is not
// below zero when free and the app's memory pass the total.
func TestFormatMemory(t *testing.T) {
	for _, c := range []struct {
		total, free, app uint64
		want             string
	}{
		{494 << 20, 366 << 20, 8 << 20, "512MB Total Kernel:138MB App:8MB Free:366MB"},
		{120 << 20, 110 << 20, 20 << 20, "128MB Total Kernel:0MB App:20MB Free:110MB"},
	} {
		got := formatMemory(c.total, c.free, c.app)
		if got != c.want {
			t.Errorf("formatMemory(%d, %d, %d) = %q; want %q", c.total, c.free, c.app, got, c.want)
		}
	}
	if appMemory() == 0 {
		t.Error("appMemory is 0")
	}
}

// TestInstalledMemory checks that the memory the kernel manages is rounded up
// to the size of memory installed.
func TestInstalledMemory(t *testing.T) {
	for total, want := range map[uint64]uint64{
		494 << 20:   512 << 20,
		512 << 20:   512 << 20,
		740 << 20:   768 << 20,
		970 << 20:   1 << 30,
		1480 << 20:  1536 << 20,
		1950 << 20:  2 << 30,
		3900 << 20:  4 << 30,
		16 << 30:    16 << 30,
		15800 << 20: 16 << 30,
	} {
		got := installedMemory(total)
		if got != want {
			t.Errorf("installedMemory(%dMB) = %dMB; want %dMB", total>>20, got>>20, want>>20)
		}
	}
}
