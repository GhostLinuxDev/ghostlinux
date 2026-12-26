package live

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// fakeApp stands in for a release process. It fails health checks until it is
// marked healthy.
type fakeApp struct {
	id      string
	done    chan struct{}
	stopped chan struct{}
	healthy atomic.Bool
	checks  atomic.Int32
	exit    func()
}

func (f *fakeApp) RoundTrip(*http.Request) (*http.Response, error) {
	f.checks.Add(1)
	status := http.StatusServiceUnavailable
	if f.healthy.Load() {
		status = http.StatusOK
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(""))}, nil
}

// launcher records the processes that Apps starts.
type launcher struct {
	started chan *fakeApp
}

func (l *launcher) start(id string, _ bool) (*Process, error) {
	f := &fakeApp{id: id, done: make(chan struct{}), stopped: make(chan struct{})}
	f.exit = sync.OnceFunc(func() { close(f.done) })
	stop := sync.OnceFunc(func() {
		f.exit()
		close(f.stopped)
	})
	l.started <- f
	return &Process{Address: f.id, Transport: f, Done: f.done, Stop: stop}, nil
}

func (l *launcher) next(t *testing.T) *fakeApp {
	t.Helper()
	select {
	case f := <-l.started:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("no process was started")
		return nil
	}
}

// booted returns Apps serving release v1.
func booted(t *testing.T) (*Apps, *launcher, *fakeApp, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &launcher{started: make(chan *fakeApp, 10)}
	apps := New(ctx, l.start)
	apps.SetRouter(&fakeRouter{})
	t.Cleanup(func() {
		cancel()
		apps.Shutdown()
	})
	err := apps.Boot("v1")
	if err != nil {
		t.Fatal(err)
	}
	return apps, l, l.next(t), cancel
}

// activate starts an activation and returns its result.
func activate(apps *Apps, id string, persist func() error) chan error {
	result := make(chan error, 1)
	go func() { result <- apps.Activate(id, "/health", 20*time.Second, deploy.Signer{}, persist) }()
	return result
}

func wait[T any](t *testing.T, channel <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func closed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

// fakeRouter stands in for the frontend. Each release's address is its ID,
// so that tests can see which release is being advertised.
type fakeRouter struct {
	mu      sync.Mutex
	address string
	limits  route.Limits
}

func (r *fakeRouter) Route(address string, limits route.Limits) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.address, r.limits = address, limits
}

// serving returns the release that requests are sent to, or "app
// unavailable" when there is none.
func serving(apps *Apps) string {
	router := apps.currentRouter().(*fakeRouter)
	router.mu.Lock()
	defer router.mu.Unlock()
	if router.address == "" {
		return "app unavailable"
	}
	return router.address
}

func TestActiveAppRestartsDuringHealthCheck(t *testing.T) {
	apps, l, first, _ := booted(t)
	var saved atomic.Int32
	result := activate(apps, "v2", func() error {
		saved.Add(1)
		return nil
	})
	candidate := l.next(t)

	// The restart happens while the candidate is still failing its check.
	first.exit()
	restarted := l.next(t)
	if restarted.id != "v1" {
		t.Fatalf("started %s in place of the crashed app", restarted.id)
	}
	wait(t, first.stopped, "the crashed process to be cleaned up")
	if serving(apps) != "v1" || saved.Load() != 0 || len(result) != 0 || apps.Restarts() != 1 {
		t.Fatalf("serving %q, saved %d, restarts %d", serving(apps), saved.Load(), apps.Restarts())
	}

	candidate.healthy.Store(true)
	err := wait(t, result, "the activation")
	if err != nil {
		t.Fatal(err)
	}
	if serving(apps) != "v2" || saved.Load() != 1 || apps.Restarts() != 0 {
		t.Fatalf("serving %q, saved %d, restarts %d", serving(apps), saved.Load(), apps.Restarts())
	}
	wait(t, restarted.stopped, "the replaced app to stop")
}

// A candidate that passes while the active app is waiting to restart takes
// over, and the pending restart is dropped.
func TestSwitchWhileRestartIsPending(t *testing.T) {
	apps, l, first, _ := booted(t)
	result := activate(apps, "v2", func() error { return nil })
	candidate := l.next(t)
	first.exit()
	candidate.healthy.Store(true)
	err := wait(t, result, "the activation")
	if err != nil {
		t.Fatal(err)
	}
	wait(t, first.stopped, "the crashed app to be cleaned up")
	select {
	case f := <-l.started:
		t.Fatalf("restarted %s after it was replaced", f.id)
	case <-time.After(2500 * time.Millisecond):
	}
	if serving(apps) != "v2" {
		t.Fatalf("serving %q", serving(apps))
	}
}

func TestFailedActivationKeepsActiveApp(t *testing.T) {
	for _, test := range []struct {
		name    string
		run     func(apps *Apps, candidate *fakeApp)
		persist error
		want    string
	}{
		{
			name: "candidate exits",
			run:  func(_ *Apps, candidate *fakeApp) { candidate.exit() },
			want: "exited before passing",
		},
		{
			name: "candidate exits after passing",
			run: func(apps *Apps, candidate *fakeApp) {
				// Hold back the switch until the candidate has exited.
				apps.mu.Lock()
				defer apps.mu.Unlock()
				checked := candidate.checks.Load()
				candidate.healthy.Store(true)
				for candidate.checks.Load() == checked {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(20 * time.Millisecond)
				candidate.exit()
			},
			want: "candidate exited",
		},
		{
			name:    "selection cannot be saved",
			run:     func(_ *Apps, candidate *fakeApp) { candidate.healthy.Store(true) },
			persist: errors.New("disk full"),
			want:    "disk full",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			apps, l, first, _ := booted(t)
			var saved atomic.Int32
			result := activate(apps, "v2", func() error {
				saved.Add(1)
				return test.persist
			})
			candidate := l.next(t)
			test.run(apps, candidate)
			err := wait(t, result, "the activation")
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got error %v, want %q", err, test.want)
			}
			wait(t, candidate.stopped, "the candidate to stop")
			if test.persist == nil && saved.Load() != 0 {
				t.Fatal("saved a failed candidate")
			}
			if serving(apps) != "v1" || closed(first.stopped) {
				t.Fatalf("active app changed: serving %q", serving(apps))
			}
		})
	}
}

func TestShutdownDuringHealthCheck(t *testing.T) {
	apps, l, first, cancel := booted(t)
	result := activate(apps, "v2", func() error {
		t.Error("saved a release during shutdown")
		return nil
	})
	candidate := l.next(t)
	cancel()
	apps.Shutdown()
	err := wait(t, result, "the activation")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("activation: %v", err)
	}
	wait(t, first.stopped, "the active app to stop")
	wait(t, candidate.stopped, "the candidate to stop")
	if serving(apps) != "app unavailable" {
		t.Fatalf("still serving %q", serving(apps))
	}
}

// A restart for a new helper release starts the same release again, moves
// requests to it and stops the old process, which is not then restarted.
func TestRestartReplacesTheActiveApp(t *testing.T) {
	apps, l, first, _ := booted(t)
	err := apps.Restart()
	if err != nil {
		t.Fatal(err)
	}
	second := l.next(t)
	if second.id != "v1" || second == first {
		t.Fatalf("restart started %q", second.id)
	}
	wait(t, first.stopped, "the old process to stop")
	if apps.Restarts() != 1 || serving(apps) != "v1" {
		t.Fatalf("after restart: %d restarts, serving %s", apps.Restarts(), serving(apps))
	}
	select {
	case extra := <-l.started:
		t.Fatalf("the stopped process was restarted as %s", extra.id)
	case <-time.After(50 * time.Millisecond):
	}
	// The new process is watched as any active app is.
	second.exit()
	third := l.next(t)
	if third.id != "v1" {
		t.Fatalf("after the new process exited, %q started", third.id)
	}
}

// A deploy's events name the key that signed it. A switch the node makes by
// itself names none.
func TestDeployEventsNameTheSigner(t *testing.T) {
	signer := deploy.Signer{Key: "sha256:abc", Label: "laptop"}
	named := ` key="sha256:abc" key_label="laptop"`
	for _, test := range []struct {
		name    string
		signer  deploy.Signer
		persist error
		want    []string
	}{
		{"activated", signer, nil, []string{"deploy.started: Checking release release=v2" + named, "deploy.activated: Release activated release=v2 status=1101" + named}},
		{"failed", signer, errors.New("disk full"), []string{`deploy.failed: Release was not activated release=v2 error="disk full"` + named}},
		{"unsigned", deploy.Signer{}, nil, []string{"deploy.started: Checking release release=v2\n", "deploy.activated: Release activated release=v2 status=1101\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			apps, l, _, _ := booted(t)
			var logged bytes.Buffer
			before := log.Writer()
			log.SetOutput(&logged)
			defer log.SetOutput(before)
			result := make(chan error, 1)
			go func() {
				result <- apps.Activate("v2", "/health", 20*time.Second, test.signer, func() error { return test.persist })
			}()
			l.next(t).healthy.Store(true)
			err := wait(t, result, "the activation")
			if !errors.Is(err, test.persist) {
				t.Fatal(err)
			}
			// Nothing writes to logged after this.
			log.SetOutput(before)
			for _, want := range test.want {
				if !strings.Contains(logged.String(), want) {
					t.Errorf("no %q in:\n%s", want, logged.String())
				}
			}
		})
	}
}

func TestRetireAfterPublishing(t *testing.T) {
	apps, l, first, _ := booted(t)
	retired := make(chan time.Duration, 1)
	apps.active.Retire = func(delay time.Duration) {
		if got := serving(apps); got != "v2" {
			t.Errorf("route %s before retirement", got)
		}
		retired <- delay
	}
	result := activate(apps, "v2", func() error { return nil })
	l.next(t).healthy.Store(true)
	if err := wait(t, result, "switch"); err != nil {
		t.Fatal(err)
	}
	if got := wait(t, retired, "retirement"); got != 30*time.Second {
		t.Fatal(got)
	}
	if closed(first.stopped) {
		t.Fatal("old app stopped before grace period")
	}
	first.exit()
}
