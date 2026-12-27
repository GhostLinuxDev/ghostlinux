package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func freshGuard(t *testing.T) *[]events.Event {
	t.Helper()
	requests = ratelimit.New(requestLimit, requestWindow)
	probes = ratelimit.New(allowedProbes, probeWindow)
	bans = &banList{until: map[string]time.Time{}}
	banEvents = ratelimit.New(1, time.Minute)
	unreportedBans.Store(0)
	var sent []events.Event
	sendEvent = func(event events.Event) { sent = append(sent, event) }
	t.Cleanup(func() {
		sendEvent = events.Print
		bans = &banList{until: map[string]time.Time{}}
	})
	return &sent
}

func fixedRoute(app http.Handler, limits route.Limits) func() (http.Handler, route.Limits) {
	return func() (http.Handler, route.Limits) { return app, limits }
}

func guarded(target, remote string) (int, bool) {
	reached := false
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	guard("app.test", nil, fixedRoute(app, route.Limits{})).ServeHTTP(w, r)
	return w.Code, reached
}

func TestProbe(t *testing.T) {
	for path, want := range map[string]int{
		"/":                          0,
		"/events":                    0,
		"/.well-known/acme":          0,
		"/assets/app.js":             0,
		"/docs/wp-admin":             0,
		"/.github/workflows":         0,
		"/.env":                      http.StatusNotFound,
		"/app/.env.local":            http.StatusNotFound,
		"/.git/config":               http.StatusNotFound,
		"/.AWS/credentials":          http.StatusNotFound,
		"/wp-login.php":              http.StatusNotFound,
		"/vendor/phpunit/x/eval.php": http.StatusNotFound,
		"/wp-admin/":                 http.StatusNotFound,
		"/cgi-bin/luci":              http.StatusNotFound,
		"/a/../../etc/passwd":        http.StatusBadRequest,
		"/a/./b":                     http.StatusBadRequest,
		"/a\\b":                      http.StatusBadRequest,
		"/a\x00":                     http.StatusBadRequest,
		"/%2e%2e/etc/passwd":         http.StatusBadRequest,
		"/files/%2F":                 http.StatusBadRequest,
	} {
		got := probe(path)
		if got != want {
			t.Errorf("probe(%q) = %d, want %d", path, got, want)
		}
	}
}

func TestGuardPassesOrdinaryRequests(t *testing.T) {
	freshGuard(t)
	status, reached := guarded("/events?q=1", "192.0.2.1:1000")
	if status != http.StatusOK || !reached {
		t.Fatalf("got %d, reached %v", status, reached)
	}
}

func TestGuardDecodesOnce(t *testing.T) {
	freshGuard(t)
	// The client encoded the dots once, so the path holds them decoded.
	status, reached := guarded("/%2e%2e/etc/passwd", "192.0.2.1:1000")
	if status != http.StatusBadRequest || reached {
		t.Fatalf("got %d, reached %v", status, reached)
	}
	status, reached = guarded("/%252e%252e/etc/passwd", "192.0.2.1:1000")
	if status != http.StatusBadRequest || reached {
		t.Fatalf("encoded twice: got %d, reached %v", status, reached)
	}
}

func TestGuardBansAProbingAddress(t *testing.T) {
	sent := freshGuard(t)
	for i := range allowedProbes {
		status, reached := guarded("/.env", "192.0.2.1:1000")
		if status != http.StatusNotFound || reached {
			t.Fatalf("probe %d: got %d, reached %v", i, status, reached)
		}
		if bans.has("192.0.2.1", time.Now()) {
			t.Fatalf("banned after %d probes", i+1)
		}
	}
	guarded("/wp-login.php", "192.0.2.1:2000")
	if !bans.has("192.0.2.1", time.Now()) {
		t.Fatal("not banned after one probe too many")
	}
	status, reached := guarded("/", "192.0.2.1:3000")
	if status != http.StatusForbidden || reached {
		t.Fatalf("banned address: got %d, reached %v", status, reached)
	}
	status, reached = guarded("/", "192.0.2.2:1000")
	if status != http.StatusOK || !reached {
		t.Fatalf("other address: got %d, reached %v", status, reached)
	}
	if len(*sent) != 1 || (*sent)[0].Event != "gohost.address_banned" || (*sent)[0].Level != events.LevelWarn {
		t.Fatalf("events: %+v", *sent)
	}
}

func TestGuardReportsBansOnceAMinute(t *testing.T) {
	sent := freshGuard(t)
	now := time.Now()
	countProbes := func(address string) {
		for range allowedProbes + 1 {
			countProbe(address, now)
		}
	}
	countProbes("192.0.2.1")
	countProbes("192.0.2.2")
	countProbes("192.0.2.3")
	if len(*sent) != 1 {
		t.Fatalf("sent %d events, want 1", len(*sent))
	}
	if unreportedBans.Load() != 2 {
		t.Fatalf("%d bans left to report, want 2", unreportedBans.Load())
	}
}

func TestGuardLimitsRequests(t *testing.T) {
	freshGuard(t)
	requests = ratelimit.New(2, time.Minute)
	for range 2 {
		status, _ := guarded("/", "192.0.2.1:1000")
		if status != http.StatusOK {
			t.Fatalf("within the limit: got %d", status)
		}
	}
	reached := false
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:1000"
	w := httptest.NewRecorder()
	guard("app.test", nil, fixedRoute(app, route.Limits{})).ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || reached || w.Header().Get("Retry-After") == "" {
		t.Fatalf("past the limit: got %d, reached %v, Retry-After %q", w.Code, reached, w.Header().Get("Retry-After"))
	}
	// A flood is limited but not banned: a busy producer may send one.
	if bans.has("192.0.2.1", time.Now()) {
		t.Fatal("banned for sending too many requests")
	}
}

func TestBansEnd(t *testing.T) {
	list := &banList{until: map[string]time.Time{}}
	now := time.Now()
	list.add("192.0.2.1", now)
	if !list.has("192.0.2.1", now.Add(banLength-time.Second)) {
		t.Fatal("ban ended early")
	}
	if list.has("192.0.2.1", now.Add(banLength)) || len(list.until) != 0 {
		t.Fatal("ban did not end")
	}
}

func TestFullBanListStillBans(t *testing.T) {
	list := &banList{until: map[string]time.Time{}}
	now := time.Now()
	for i := range maxBans {
		list.add(net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)).String(), now)
	}
	list.add("192.0.2.1", now)
	if len(list.until) != maxBans || !list.has("192.0.2.1", now) {
		t.Fatalf("holds %d bans, newest banned %v", len(list.until), list.has("192.0.2.1", now))
	}
	// Bans that have ended make room first.
	later := now.Add(banLength)
	list.add("192.0.2.2", later)
	if len(list.until) != 1 || !list.has("192.0.2.2", later) {
		t.Fatalf("holds %d bans after the old ones ended", len(list.until))
	}
}

func TestListenerRefusesBannedAddress(t *testing.T) {
	freshGuard(t)
	bans.add("192.0.2.1", time.Now())
	source := &offers{queue: make(chan net.Conn, 4)}
	listener := LimitConnections(source, 10, 2)
	banned, other := source.offer("192.0.2.1"), source.offer("192.0.2.2")
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if conn.RemoteAddr() != other.remote || banned.closes.Load() != 1 {
		t.Fatal("the banned address's connection should be closed and the next accepted")
	}
}

func TestGuardLimitsBodies(t *testing.T) {
	freshGuard(t)
	reached := false
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("small"))
	r.RemoteAddr = "192.0.2.1:1000"
	r.ContentLength = maxBodyBytes + 1
	w := httptest.NewRecorder()
	guard("app.test", nil, fixedRoute(app, route.Limits{})).ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || reached {
		t.Fatalf("declared too large: got %d, reached %v", w.Code, reached)
	}
	if bans.has("192.0.2.1", time.Now()) {
		t.Fatal("banned for a large body")
	}

	// A body of unknown size is cut off where the limit ends.
	var read error
	app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, read = io.Copy(io.Discard, r.Body)
	})
	r = httptest.NewRequest(http.MethodPost, "/upload", io.LimitReader(zeros{}, maxBodyBytes+1))
	r.RemoteAddr = "192.0.2.1:1000"
	r.ContentLength = -1
	guard("app.test", nil, fixedRoute(app, route.Limits{})).ServeHTTP(httptest.NewRecorder(), r)
	var tooLarge *http.MaxBytesError
	if !errors.As(read, &tooLarge) {
		t.Fatalf("reading an undeclared body past the limit: %v", read)
	}
}

// zeros is an endless body.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// deadlines records the deadlines a handler sets on its connection.
type deadlines struct {
	http.ResponseWriter
	read, write time.Time
}

func (d *deadlines) SetReadDeadline(deadline time.Time) error {
	d.read = deadline
	return nil
}

func (d *deadlines) SetWriteDeadline(deadline time.Time) error {
	d.write = deadline
	return nil
}

func TestGuardUsesTheLimitsOfTheRelease(t *testing.T) {
	freshGuard(t)
	var limits route.Limits
	reached := false
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	send := func(length int64) (*deadlines, int) {
		reached = false
		r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("small"))
		r.RemoteAddr = "192.0.2.1:1000"
		r.ContentLength = length
		recorder := httptest.NewRecorder()
		w := &deadlines{ResponseWriter: recorder}
		guard("app.test", nil, fixedRoute(app, limits)).ServeHTTP(w, r)
		return w, recorder.Code
	}

	// A release that asks for more gets it, and one timeout for the request.
	limits = route.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}
	start := time.Now()
	w, code := send(maxBodyBytes + 1)
	if code != http.StatusOK || !reached {
		t.Fatalf("a body within the release's limit: got %d, reached %v", code, reached)
	}
	if w.read.Before(start.Add(time.Hour)) || w.read.After(time.Now().Add(time.Hour)) || !w.write.Equal(w.read) {
		t.Fatalf("deadlines %s and %s, want both an hour from the request", w.read, w.write)
	}
	_, code = send(4<<30 + 1)
	if code != http.StatusRequestEntityTooLarge || reached {
		t.Fatalf("a body past the release's limit: got %d, reached %v", code, reached)
	}

	// A release may also ask for less.
	limits = route.Limits{MaxRequestBytes: 4}
	_, code = send(5)
	if code != http.StatusRequestEntityTooLarge || reached {
		t.Fatalf("a body past a lower limit: got %d, reached %v", code, reached)
	}

	// The next release asks for nothing, and has the proxy's own limits.
	limits = route.Limits{}
	w, code = send(maxBodyBytes)
	if code != http.StatusOK || !w.read.IsZero() || !w.write.IsZero() {
		t.Fatalf("a release with no limits: got %d, deadlines %s and %s", code, w.read, w.write)
	}
	_, code = send(maxBodyBytes + 1)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body past the proxy's limit: got %d", code)
	}
}

func BenchmarkProxyPath(b *testing.B) {
	for b.Loop() {
		probe("/articles/2026/12/a-new-release")
	}
}
