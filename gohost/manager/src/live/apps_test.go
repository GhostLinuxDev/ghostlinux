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
	"testing/synctest"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/crashloop"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

type fakeApp struct {
	launch  Launch
	handle  uint64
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
	nextID  atomic.Uint64
	active  atomic.Uint64
}

func (l *launcher) start(id string, launch Launch) (*Process, error) {
	f := &fakeApp{launch: launch, handle: l.nextID.Add(1), id: id, done: make(chan struct{}), stopped: make(chan struct{})}
	f.exit = sync.OnceFunc(func() { l.active.CompareAndSwap(f.handle, 0); close(f.done) })
	stop := sync.OnceFunc(func() {
		f.exit()
		close(f.stopped)
	})
	l.started <- f
	return &Process{ID: f.handle, Helpers: []string{"echoer"}, Transport: f, Done: f.done, Stop: stop}, nil
}

func (l *launcher) next(t *testing.T) *fakeApp {
	t.Helper()
	return wait(t, l.started, "a process to start")
}

func boot(t *testing.T) (*Apps, *launcher, *fakeApp, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &launcher{started: make(chan *fakeApp, 10)}
	apps := New(ctx, l.start)
	t.Cleanup(func() {
		cancel()
		apps.Shutdown()
	})
	err := apps.Boot("v1", deploy.Health{Path: "/ready", Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return apps, l, l.next(t), cancel
}

func booted(t *testing.T) (*Apps, *launcher, *fakeApp, context.CancelFunc) {
	t.Helper()
	apps, l, first, cancel := boot(t)
	apps.Serve(func(id uint64, _ route.Limits) int { l.active.Store(id); return 0 }, nil, nil)
	return apps, l, first, cancel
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
	case <-time.After(time.Second):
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

func TestActiveAppRestartsDuringHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apps, l, first, _ := booted(t)
		var saved atomic.Int32
		result := activate(apps, "v2", func() error {
			saved.Add(1)
			return nil
		})
		candidate := l.next(t)

		// The restart happens while the candidate is still failing its check.
		first.exit()
		restarted := <-l.started
		if restarted.id != "v1" {
			t.Fatalf("started %s in place of the crashed app", restarted.id)
		}
		// l.next observes launch. Check the switch after swap releases the lock.
		apps.mu.Lock()
		active := l.active.Load()
		apps.mu.Unlock()
		if active != restarted.handle || saved.Load() != 0 || len(result) != 0 || apps.Restarts() != 1 {
			t.Fatalf("serving %d, saved %d, restarts %d", l.active.Load(), saved.Load(), apps.Restarts())
		}

		candidate.healthy.Store(true)
		err := wait(t, result, "the activation")
		if err != nil {
			t.Fatal(err)
		}
		if l.active.Load() != candidate.handle || saved.Load() != 1 || apps.Restarts() != 0 {
			t.Fatalf("serving %d, saved %d, restarts %d", l.active.Load(), saved.Load(), apps.Restarts())
		}
		if closed(restarted.stopped) {
			t.Fatal("manager stopped the app instead of leaving retirement to init")
		}
		restarted.exit()
	})
}

// A successful activation supersedes a pending restart.
func TestSwitchWhileRestartIsPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apps, l, first, _ := booted(t)
		result := activate(apps, "v2", func() error { return nil })
		candidate := l.next(t)
		first.exit()
		synctest.Wait() // The watcher has scheduled the restart.
		candidate.healthy.Store(true)
		err := wait(t, result, "the activation")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(crashloop.FirstDelay) // Advance the virtual clock past the restart.
		synctest.Wait()
		select {
		case f := <-l.started:
			t.Fatalf("restarted %s after it was replaced", f.id)
		default:
		}
		if l.active.Load() != candidate.handle {
			t.Fatalf("serving %d", l.active.Load())
		}
	})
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
			if l.active.Load() != first.handle || closed(first.stopped) {
				t.Fatalf("active app changed: serving %d", l.active.Load())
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
	if l.active.Load() != 0 {
		t.Fatalf("still serving %d", l.active.Load())
	}
}

func TestHelperRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apps, _, _, _ := booted(t)
		removed := 0
		remove := func() error {
			if apps.activation.TryLock() {
				t.Fatal("app can switch during removal")
			}
			removed++
			return nil
		}
		if err := apps.RemoveHelper("echoer", remove); err != deploy.ErrHelperInUse {
			t.Fatalf("active dependency: %v", err)
		}
		apps.activation.Lock()
		err := apps.RemoveHelper("other", remove)
		apps.activation.Unlock()
		if err != deploy.ErrBusy {
			t.Fatalf("during activation: %v", err)
		}
		if err := apps.RemoveHelper("other", remove); err != nil || removed != 1 {
			t.Fatalf("unused helper: %v, removals %d", err, removed)
		}
	})
}

func TestHelperReplacesTheActiveAppAfterHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apps, l, first, _ := booted(t)
		saved := atomic.Bool{}
		result := make(chan error, 1)
		go func() {
			result <- apps.ActivateHelper("echoer", "new", func() error {
				saved.Store(true)
				return nil
			})
		}()
		second := l.next(t)
		if second.launch != (Launch{Helper: "echoer", HelperRelease: "new"}) || saved.Load() || l.active.Load() != first.handle {
			t.Fatal("switched before checking the proposed helper")
		}
		second.healthy.Store(true)
		if err := wait(t, result, "helper activation"); err != nil || !saved.Load() {
			t.Fatalf("helper activation: saved %t, err %v", saved.Load(), err)
		}
		if second.id != "v1" || second == first {
			t.Fatalf("restart started %q", second.id)
		}
		if second.checks.Load() == 0 || closed(first.stopped) {
			t.Fatal("skipped health check or stopped old process")
		}
		first.exit()
		if apps.Restarts() != 1 || l.active.Load() != second.handle {
			t.Fatalf("after restart: %d restarts, serving %d", apps.Restarts(), l.active.Load())
		}
		synctest.Wait()
		select {
		case extra := <-l.started:
			t.Fatalf("the stopped process was restarted as %s", extra.id)
		default:
		}
		// The new process is watched as any active app is.
		second.exit()
		third := <-l.started
		if third.id != "v1" {
			t.Fatalf("after the new process exited, %q started", third.id)
		}
	})
}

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
			synctest.Test(t, func(t *testing.T) {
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
		})
	}
}

func TestReconcileAfterManagerRestart(t *testing.T) {
	apps, _, first, _ := boot(t)
	first.exit()
	got := first.handle
	apps.Serve(func(id uint64, _ route.Limits) int { got = id; return 0 }, nil, nil)
	if got != 0 {
		t.Errorf("advertised exited app %d", got)
	}
}

func TestHelperFailureKeepsAppAndSelection(t *testing.T) {
	apps, l, first, _ := booted(t)
	result := make(chan error, 1)
	var saved atomic.Bool
	go func() {
		result <- apps.ActivateHelper("echoer", "bad", func() error {
			saved.Store(true)
			return nil
		})
	}()
	candidate := l.next(t)
	candidate.exit()
	if err := wait(t, result, "helper rejection"); err == nil || saved.Load() || l.active.Load() != first.handle || apps.Restarts() != 0 {
		t.Fatalf("helper rejection: saved %t, err %v", saved.Load(), err)
	}
	wait(t, candidate.stopped, "failed candidate cleanup")
}

func TestResumePendingRollback(t *testing.T) {
	apps, _, first, _ := boot(t)
	reverted := make(chan string, 1)
	apps.Serve(func(id uint64, _ route.Limits) int {
		if id != first.handle {
			t.Errorf("restored handle %d, want %d", id, first.handle)
		}
		return crashloop.Limit
	}, nil, func(id, reason string) error {
		reverted <- id
		return nil
	})
	if got := wait(t, reverted, "restored rollback"); got != first.id {
		t.Fatalf("reverted %q", got)
	}
}

func TestRollbackUsesInitFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apps, _, first, _ := boot(t)
		apps.active.Failures = 2
		apps.start = func(string, Launch) (*Process, error) { return nil, errors.New("failed start") }
		var attempts []time.Duration
		start := time.Now()
		apps.Serve(func(uint64, route.Limits) int { return 1 }, func(string) int { return 3 }, func(string, string) error {
			attempts = append(attempts, time.Since(start))
			if len(attempts) == 1 {
				return deploy.ErrBusy
			}
			return nil
		})
		first.exit()
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if len(attempts) != 2 || attempts[0] != 4*time.Second || attempts[1] != 12*time.Second {
			t.Fatalf("rollback attempts at %v, want busy at 4s and accepted at 12s", attempts)
		}
	})
}
