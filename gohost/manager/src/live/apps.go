// Package live keeps one app release serving requests. It restarts the release
// when it exits and switches to another once that passes a health check. A
// Router, the proxy, carries the requests: Apps tells it which release's
// address to send them to.
package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/crashloop"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// drainWait is how long a replaced app has to finish its requests.
const drainWait = ipc.Retirement

// Process is a started release. The caller of New fills in every field.
type Process struct {
	// Address is the loopback address the process listens on.
	Address string
	// Limits are the limits on a request that the release asked for.
	Limits route.Limits
	// Transport reaches the process for health checks.
	Transport http.RoundTripper
	// Done is closed when the process has exited.
	Done <-chan struct{}
	// Output returns the last lines the process printed. It may be nil.
	Output func() []string
	// Stop ends the process, releases its resources and returns once it has
	// exited.
	Stop func()
	// Retire delegates the grace period to PID 1, which survives manager restarts.
	Retire func(time.Duration)
}

// Router sends requests to the active release.
type Router interface {
	// Route sends new requests to address, under limits where that sets
	// any, or answers them with 503 when address is "".
	Route(address string, limits route.Limits)
}

// Apps keeps the active release, and tells its Router where it is.
type Apps struct {
	// Revert replaces a release that keeps crashing. Set it before the first
	// call to Activate.
	Revert func(failed, reason string) error

	ctx   context.Context
	start func(id string, candidate bool) (*Process, error)
	// activation allows one switch at a time. Take it before mu.
	activation sync.Mutex
	// mu serialises changes of the active app. Never hold it while waiting for
	// a health check, or a crashed app could not restart.
	mu       sync.Mutex
	route    sync.RWMutex
	active   *app
	restarts atomic.Uint64
	// routerMu guards router, which SetRouter sets once.
	routerMu sync.Mutex
	router   Router
}

type app struct {
	*Process
	id      string
	started time.Time
	// crashes is shared by every restart of a release. Only the watcher of
	// the active process uses it.
	crashes *crashloop.Crashes
}

// New returns an Apps which launches releases with start. candidate is true
// for a release being checked before activation, and false at boot and for a
// restart. Cancelling ctx stops health checks and restarts.
func New(ctx context.Context, start func(id string, candidate bool) (*Process, error)) *Apps {
	return &Apps{ctx: ctx, start: start}
}

// Boot starts the selected release without a health check.
func (m *Apps) Boot(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	initial, err := m.launch(id, false)
	if err != nil {
		return err
	}
	initial.crashes = crashloop.Booted()
	m.swap(initial)
	return nil
}

// Restarts counts restarts of the active release since boot or activation.
func (m *Apps) Restarts() uint64 {
	return m.restarts.Load()
}

// SetRouter makes router carry the requests from now on, and sends it to the
// active release, if there is one. Until it is called, no request reaches a
// release.
func (m *Apps) SetRouter(router Router) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routerMu.Lock()
	m.router = router
	m.routerMu.Unlock()
	address, limits := m.activeAddress()
	router.Route(address, limits)
}

// currentRouter returns the router, or nil before SetRouter.
func (m *Apps) currentRouter() Router {
	m.routerMu.Lock()
	defer m.routerMu.Unlock()
	return m.router
}

// activeAddress is the active release's address and the limits it asked
// for, or "" when none is active. The caller holds mu.
func (m *Apps) activeAddress() (string, route.Limits) {
	m.route.RLock()
	defer m.route.RUnlock()
	if m.active == nil || m.active.exited() {
		return "", route.Limits{}
	}
	return m.active.Address, m.active.Limits
}

// Activate starts a release and switches requests to it once it passes the
// health check and persist has saved the selection. The active release keeps
// serving, and restarting if it exits, until then. The events it sends name
// signer, the key that asked for the release.
func (m *Apps) Activate(id, healthPath string, timeout time.Duration, signer deploy.Signer, persist func() error) error {
	m.activation.Lock()
	defer m.activation.Unlock()
	ctx, cancel := context.WithTimeout(m.ctx, timeout)
	defer cancel()
	err := ctx.Err()
	if err != nil {
		return err
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "deploy.started", Message: "Checking release",
		Release: id, Attributes: withSigner(nil, signer)})
	candidate, err := m.launch(id, true)
	if err != nil {
		reportFailedActivation(id, signer, 0, err, nil)
		return err
	}
	err = candidate.checkHealth(ctx, healthPath)
	if err != nil {
		output := candidate.reportOutput()
		go candidate.Stop()
		reportFailedActivation(id, signer, events.StatusCandidateHealthFailed, err, output)
		return err
	}
	old, err := m.promote(candidate, persist)
	if err != nil {
		output := candidate.reportOutput()
		go candidate.Stop()
		reportFailedActivation(id, signer, 0, err, output)
		return err
	}
	if old != nil {
		m.drain(old)
	}
	log.Printf("GoHost deploy: activated release %s", id)
	events.Send(events.Event{Level: events.LevelInfo, Event: "deploy.activated", Message: "Release activated",
		Release: id, Status: events.StatusDeploymentActivated, Attributes: withSigner(nil, signer)})
	return nil
}

// promote saves the selection and moves requests to a checked candidate. It
// returns the app it replaced.
func (m *Apps) promote(candidate *app, persist func() error) (*app, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.ctx.Err()
	if err != nil {
		return nil, err
	}
	if candidate.exited() {
		return nil, errors.New("candidate exited after its health check")
	}
	err = persist()
	if err != nil {
		return nil, err
	}
	m.restarts.Store(0)
	candidate.crashes = crashloop.Activated(time.Now())
	return m.swap(candidate), nil
}

// Shutdown stops routing requests and stops the active app. It waits for any
// activation to finish, so cancel the context first.
func (m *Apps) Shutdown() {
	m.activation.Lock()
	defer m.activation.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.route.Lock()
	active := m.active
	m.active = nil
	m.route.Unlock()
	router := m.currentRouter()
	if router != nil {
		router.Route("", route.Limits{})
	}
	if active != nil {
		active.Stop()
	}
}

func reportFailedActivation(id string, signer deploy.Signer, status int, err error, output []string) {
	events.Send(events.Event{Level: events.LevelError, Event: "deploy.failed", Message: "Release was not activated",
		Release: id, Status: status, Attributes: withOutput(withSigner(events.ErrorAttributes(err), signer), output)})
}

// withSigner adds the key that signed a deploy to an event's attributes. A
// switch the node makes by itself has none.
func withSigner(attributes map[string]json.RawMessage, signer deploy.Signer) map[string]json.RawMessage {
	values := map[string]any{}
	if signer.Key != "" {
		values["key"] = signer.Key
	}
	if signer.Label != "" {
		values["key_label"] = signer.Label
	}
	encoded := events.Attributes(values)
	maps.Copy(encoded, attributes)
	return encoded
}

// reportOutput writes the last lines the app printed to GoHost's own log, and
// returns them for an event. Routine app output is not kept, so this is how a
// crash or a rejected release explains itself.
func (a *app) reportOutput() []string {
	if a.Output == nil {
		return nil
	}
	lines := a.Output()
	short := a.id[:min(len(a.id), 12)]
	for _, line := range lines {
		log.Printf("[%s] %s", short, line)
	}
	return lines
}

func (m *Apps) launch(id string, candidate bool) (*app, error) {
	process, err := m.start(id, candidate)
	if err != nil {
		return nil, err
	}
	return &app{Process: process, id: id, started: time.Now()}, nil
}

// swap makes next the active app and returns the one it replaced. The caller
// holds mu.
func (m *Apps) swap(next *app) *app {
	m.route.Lock()
	old := m.active
	m.active = next
	m.route.Unlock()
	router := m.currentRouter()
	if router != nil {
		router.Route(next.Address, next.Limits)
	}
	go m.watch(next)
	return old
}

// watch restarts the active app when it exits, waiting longer each time it
// keeps exiting. A newly activated release that keeps exiting is replaced by
// the previous release.
func (m *Apps) watch(watched *app) {
	select {
	case <-m.ctx.Done():
		return
	case <-watched.Done:
	}
	uptime := time.Since(watched.started)
	// Withdraw a dead port before it can be reused during the restart delay.
	m.mu.Lock()
	active := m.isActive(watched)
	if router := m.currentRouter(); active && router != nil {
		router.Route("", route.Limits{})
	}
	m.mu.Unlock()
	if active {
		events.Send(events.Event{Level: events.LevelWarn, Event: "supervisor.app_exited",
			Message: "App exited", Release: watched.id, Attributes: withOutput(nil, watched.reportOutput())})
	}
	// Apps stopped on purpose are no longer active by the time they exit.
	for m.isActive(watched) {
		delay, revert := watched.crashes.Record(time.Now(), uptime)
		if revert {
			m.revert(watched)
		}
		log.Printf("GoHost app %s: restarting in %s", watched.id, delay)
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(delay):
		}
		restarted, err := m.restart(watched)
		if err != nil {
			log.Printf("GoHost app %s: restart failed: %v", watched.id, err)
			events.Send(events.Event{Level: events.LevelError, Event: "supervisor.app_restart_failed",
				Message: "App did not restart", Release: watched.id, Attributes: events.ErrorAttributes(err)})
			uptime = 0
			continue
		}
		if restarted {
			events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_restarted",
				Message: "App restarted", Release: watched.id})
		}
		return
	}
}

// revert asks for the previous release in place of one that keeps crashing.
// While another activation is running, it tries again after the next exit.
func (m *Apps) revert(crashing *app) {
	reason := fmt.Sprintf("crashed %d times within %s of activation", crashloop.Limit, crashloop.Window)
	log.Printf("GoHost app %s: %s, switching to the previous release", crashing.id, reason)
	events.Send(events.Event{Level: events.LevelError, Event: "supervisor.crash_loop",
		Message: "App keeps crashing, switching to the previous release", Release: crashing.id})
	// Must not hold mu here: the switch calls Activate.
	err := m.Revert(crashing.id, reason)
	if errors.Is(err, deploy.ErrBusy) {
		log.Printf("GoHost app %s: switch to previous release: %v", crashing.id, err)
		return
	}
	if err != nil {
		log.Printf("GoHost app %s: switch to previous release: %v", crashing.id, err)
		events.Send(events.Event{Level: events.LevelError, Event: "supervisor.revert_failed",
			Message: "Could not switch to the previous release", Release: crashing.id, Attributes: events.ErrorAttributes(err)})
	}
	crashing.crashes.Settle()
}

// restart replaces an exited app with a new process of the same release. It
// does nothing if another app has become active.
func (m *Apps) restart(exited *app) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isActive(exited) || m.ctx.Err() != nil {
		return false, nil
	}
	next, err := m.launch(exited.id, false)
	if err != nil {
		return false, err
	}
	next.crashes = exited.crashes
	m.restarts.Add(1)
	m.swap(next)
	go exited.Stop()
	return true, nil
}

// Restart replaces the active app with a new process of the same release,
// as after an exit and with no health check, and stops the old one once its
// grace period ends. It does nothing when no app is active.
func (m *Apps) Restart() error {
	old, err := m.replaceActive()
	if err != nil || old == nil {
		return err
	}
	m.restarts.Add(1)
	events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_restarted",
		Message: "App restarted", Release: old.id})
	m.drain(old)
	return nil
}

// replaceActive starts the active release again and returns the app it
// replaced, or nil when none is active.
func (m *Apps) replaceActive() (*app, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.route.RLock()
	current := m.active
	m.route.RUnlock()
	if current == nil || m.ctx.Err() != nil {
		return nil, nil
	}
	next, err := m.launch(current.id, false)
	if err != nil {
		return nil, err
	}
	next.crashes = current.crashes
	return m.swap(next), nil
}

func (m *Apps) isActive(candidate *app) bool {
	m.route.RLock()
	defer m.route.RUnlock()
	return m.active == candidate
}

func (a *app) exited() bool {
	select {
	case <-a.Done:
		return true
	default:
		return false
	}
}

// drain begins retirement without delaying the deployment response.
func (m *Apps) drain(a *app) {
	if a.Retire != nil {
		a.Retire(drainWait)
		return
	}
	a.Stop()
}

func (a *app) checkHealth(ctx context.Context, path string) error {
	client := &http.Client{
		Transport:     a.Transport,
		Timeout:       time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	lastStatus := 0
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://app"+path, nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err == nil {
			lastStatus = response.StatusCode
			response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				if a.exited() {
					return errors.New("candidate exited during health check")
				}
				return nil
			}
		}
		select {
		case <-a.Done:
			return errors.New("candidate exited before passing health check")
		case <-ctx.Done():
			if lastStatus != 0 {
				return fmt.Errorf("health check %s last returned HTTP %d: %w", path, lastStatus, ctx.Err())
			}
			return fmt.Errorf("candidate did not pass health check: %w", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}
