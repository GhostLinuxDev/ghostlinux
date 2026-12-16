package events

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// receiver is a fake log URL that keeps what it is sent.
type receiver struct {
	mu      sync.Mutex
	batches [][]map[string]any
	auth    []string
	paths   []string
}

func (r *receiver) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var batch []map[string]any
	err = json.Unmarshal(body, &batch)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.batches = append(r.batches, batch)
	r.auth = append(r.auth, req.Header.Get("Authorization"))
	r.paths = append(r.paths, req.URL.Path)
	r.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
}

func TestSendPostsToTheLogURL(t *testing.T) {
	err := Setup(Options{URL: "https://logs.example.com", Key: "k", Source: "shop.gohost", Node: "app-a"})
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{}
	current.Load().client.Transport = r
	t.Cleanup(func() { current.Store(nil) })

	Send(Event{Event: "deploy.activated", Message: "Release activated", Release: "abc", Status: StatusDeploymentActivated})
	Flush(2 * time.Second)

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.batches) != 1 || len(r.batches[0]) != 1 {
		t.Fatalf("sent %v", r.batches)
	}
	got := r.batches[0][0]
	for field, want := range map[string]any{"event": "deploy.activated", "source": "shop.gohost", "node": "app-a",
		"release": "abc", "status": float64(1101), "level": float64(20), "version": float64(1)} {
		if got[field] != want {
			t.Errorf("%s is %v, want %v", field, got[field], want)
		}
	}
	if got["event_id"] == "" || got["time"] == "" {
		t.Errorf("no event_id or time in %v", got)
	}
	if r.auth[0] != "Bearer k" || r.paths[0] != "/events" {
		t.Errorf("sent to %s with %q", r.paths[0], r.auth[0])
	}
}

func TestSendWithNoURLOnlyPrints(t *testing.T) {
	err := Setup(Options{Source: "gohost"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { current.Store(nil) })
	Send(Event{Event: "gohost.started", Message: "GoHost started"})
	if len(queue) != 0 {
		t.Fatal("an event was queued with no log URL")
	}
}

func TestLine(t *testing.T) {
	event := Event{Event: "deploy.failed", Message: "Release was not activated", Release: "0123456789abcdef", Status: StatusCandidateHealthFailed,
		Attributes: ErrorAttributes(errors.New("health check timed out"))}
	event.Attributes["output"] = json.RawMessage(`"panic: boom"`)
	want := `GoHost event deploy.failed: Release was not activated release=0123456789ab status=1102 error="health check timed out"`
	if got := Line(event); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://logs.example.com": true, "http://127.0.0.1:8081": true, "http://logs.test": true,
		"http://10.0.2.100:8081": false, "ftp://logs.example.com": false, "logs": false,
	} {
		if err := checkURL(raw); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestLocal(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://127.0.0.1":              true,
		"http://127.0.0.1:80/":          true,
		"https://127.0.0.1":             false,
		"http://localhost":              false,
		"https://ingest.louderlogs.com": false,
		"http://logs.test":              false,
		"":                              false,
	} {
		if got := Local(raw); got != want {
			t.Errorf("Local(%q) = %v, want %v", raw, got, want)
		}
	}
}

// answers is a fake log URL that gives each request the next status in turn,
// and fails to connect for a status of 0.
type answers struct {
	mu       sync.Mutex
	statuses []int
	posts    int
}

func (a *answers) RoundTrip(req *http.Request) (*http.Response, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	status := http.StatusOK
	if a.posts < len(a.statuses) {
		status = a.statuses[a.posts]
	}
	a.posts++
	if status == 0 {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
}

func TestSendRetriesOnceAfterARandomDelay(t *testing.T) {
	previous := sleep
	t.Cleanup(func() { sleep = previous })
	for _, test := range []struct {
		name     string
		statuses []int
		posts    int
		retried  bool
	}{
		{"unreachable then sent", []int{0}, 2, true},
		{"restarting then sent", []int{http.StatusBadGateway}, 2, true},
		{"unavailable twice", []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}, 2, true},
		{"busy then sent", []int{http.StatusTooManyRequests}, 2, true},
		{"wrong key", []int{http.StatusUnauthorized}, 1, false},
		{"refused", []int{http.StatusBadRequest}, 1, false},
		{"sent", nil, 1, false},
	} {
		var waits []time.Duration
		sleep = func(d time.Duration) { waits = append(waits, d) }
		err := Setup(Options{URL: "https://logs.example.com", Key: "k"})
		if err != nil {
			t.Fatal(err)
		}
		a := &answers{statuses: test.statuses}
		current.Load().client.Transport = a
		Send(Event{Event: "gohost.started", Message: "GoHost started"})
		Flush(2 * time.Second)
		a.mu.Lock()
		posts := a.posts
		a.mu.Unlock()
		if posts != test.posts {
			t.Errorf("%s: %d posts, want %d", test.name, posts, test.posts)
		}
		if test.retried != (len(waits) == 1) || len(waits) > 1 {
			t.Errorf("%s: waited %v, retried should be %v", test.name, waits, test.retried)
		}
		for _, wait := range waits {
			if wait < retryMin || wait >= retryMax {
				t.Errorf("%s: waited %v, want from %v to %v", test.name, wait, retryMin, retryMax)
			}
		}
	}
	current.Store(nil)
}
