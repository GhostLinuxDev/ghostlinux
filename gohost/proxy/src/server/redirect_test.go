package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// collectRefused returns the events sent for refused requests, with a new
// limit of one a minute.
func collectRefused(t *testing.T) *[]events.Event {
	var sent []events.Event
	send, limit := sendEvent, refusedEvents
	sendEvent = func(event events.Event) { sent = append(sent, event) }
	refusedEvents = ratelimit.New(1, time.Minute)
	t.Cleanup(func() { sendEvent, refusedEvents = send, limit })
	return &sent
}

func TestRedirect(t *testing.T) {
	collectRefused(t)
	server := SetupRedirect("app.test", []string{"www.app.test"}, nil)
	for _, test := range []struct {
		method, url string
		status      int
		location    string
	}{
		{http.MethodGet, "http://app.test/a%20b?x=1&y=2", http.StatusPermanentRedirect, "https://app.test/a%20b?x=1&y=2"},
		{http.MethodHead, "http://APP.test:80/", http.StatusPermanentRedirect, "https://app.test/"},
		// The destination never comes from the request's own host or path.
		{http.MethodGet, "http://app.test//evil.test/", http.StatusPermanentRedirect, "https://app.test//evil.test/"},
		{http.MethodPost, "http://app.test/login", http.StatusMethodNotAllowed, ""},
		{http.MethodGet, "http://other.test/", http.StatusNotFound, ""},
		// A hostname redirected to the node's own goes straight there.
		{http.MethodGet, "http://WWW.app.test/a?x=1", http.StatusPermanentRedirect, "https://app.test/a?x=1"},
		{http.MethodPost, "http://www.app.test/login", http.StatusMethodNotAllowed, ""},
	} {
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, httptest.NewRequest(test.method, test.url, nil))
		if w.Code != test.status || w.Header().Get("Location") != test.location {
			t.Errorf("%s %s: %d %q, want %d %q", test.method, test.url, w.Code, w.Header().Get("Location"), test.status, test.location)
		}
	}
}

// A request refused for its method is told to use HTTPS, and reported once a
// minute without its query, headers or body.
func TestRedirectReportsRefused(t *testing.T) {
	sent := collectRefused(t)
	server := SetupRedirect("app.test", nil, nil)
	for range 3 {
		r := httptest.NewRequest(http.MethodPost, "http://APP.test/events?token=secret", strings.NewReader("secret body"))
		r.Header.Set("Authorization", "Bearer secret")
		r.RemoteAddr = "203.0.113.5:4000"
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed || !strings.Contains(w.Body.String(), "Use https://app.test") {
			t.Fatalf("got %d %q", w.Code, w.Body.String())
		}
	}
	// Requests for other hosts, and those redirected, are not reported.
	for _, r := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "http://other.test/events", nil),
		httptest.NewRequest(http.MethodGet, "http://app.test/events", nil),
	} {
		server.Handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if len(*sent) != 1 {
		t.Fatalf("sent %d events, want 1", len(*sent))
	}
	event := (*sent)[0]
	if event.Event != "gohost.plain_http_refused" || event.Level != events.LevelWarn || event.Status != http.StatusMethodNotAllowed || event.URL != "http://app.test/events" {
		t.Errorf("unexpected event: %+v", event)
	}
	if string(event.Attributes["method"]) != `"POST"` || string(event.Attributes["remote"]) != `"203.0.113.5"` {
		t.Errorf("unexpected attributes: %s", event.Attributes)
	}
	for name, value := range event.Attributes {
		if strings.Contains(string(value), "secret") {
			t.Errorf("attribute %s holds a secret: %s", name, value)
		}
	}
}

// Over HTTPS, requests for a redirected hostname never reach the app.
func TestRedirectNames(t *testing.T) {
	reached := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ })
	handler := redirectNames("app.test", []string{"www.app.test", "old.test"}, app)
	for _, test := range []struct {
		method, url string
		status      int
		location    string
	}{
		{http.MethodGet, "https://www.app.test/a%20b?x=1", http.StatusPermanentRedirect, "https://app.test/a%20b?x=1"},
		{http.MethodPost, "https://OLD.test:443/login", http.StatusPermanentRedirect, "https://app.test/login"},
		{http.MethodGet, "https://www.app.test//evil.test/", http.StatusPermanentRedirect, "https://app.test//evil.test/"},
		{http.MethodGet, "https://app.test/", http.StatusOK, ""},
		{http.MethodGet, "https://other.test/", http.StatusOK, ""},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(test.method, test.url, nil))
		if w.Code != test.status || w.Header().Get("Location") != test.location {
			t.Errorf("%s %s: %d %q, want %d %q", test.method, test.url, w.Code, w.Header().Get("Location"), test.status, test.location)
		}
	}
	if reached != 2 {
		t.Errorf("the app got %d requests, want 2", reached)
	}
}

// With the app given, a request from this machine reaches it, whatever its
// method or host, and every other request is still only redirected.
func TestRedirectForwardsLocalRequests(t *testing.T) {
	collectRefused(t)
	var reached []string
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})
	server := SetupRedirect("ingest.test", nil, app)
	t.Cleanup(func() { SetupRedirect("", nil, nil) })
	for _, test := range []struct {
		remote string
		status int
	}{
		{"127.0.0.1:50000", http.StatusOK},
		{"127.0.0.2:50000", http.StatusOK},
		{"203.0.113.5:50000", http.StatusMethodNotAllowed},
		{"10.131.17.245:50000", http.StatusMethodNotAllowed},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/events", strings.NewReader("[]"))
		if test.status != http.StatusOK {
			r = httptest.NewRequest(http.MethodPost, "http://ingest.test/events", strings.NewReader("[]"))
		}
		r.RemoteAddr = test.remote
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != test.status {
			t.Errorf("POST from %s: %d, want %d", test.remote, w.Code, test.status)
		}
	}
	if len(reached) != 2 || reached[0] != "POST /events" {
		t.Errorf("the app received %q, want two POST /events", reached)
	}
}

// Without the app, a request from this machine is redirected as any other.
func TestRedirectKeepsLocalRequestsWithoutTheApp(t *testing.T) {
	collectRefused(t)
	server := SetupRedirect("ingest.test", nil, nil)
	r := httptest.NewRequest(http.MethodGet, "http://ingest.test/", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	w := httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusPermanentRedirect {
		t.Errorf("GET from 127.0.0.1: %d, want %d", w.Code, http.StatusPermanentRedirect)
	}
}
