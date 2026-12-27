// Package live supervises apps and routes traffic after health checks.
package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/crashloop"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// Launch selects staged app settings or a single proposed helper.
type Launch struct {
	Candidate             bool
	Helper, HelperRelease string
}

// Process is a started release. The caller of New fills in every field.
type Process struct {
	// ID is the supervisor handle assigned to this process by init.
	ID      uint64
	Helpers []string
	// Limits are the limits on a request that the release asked for.
	Limits route.Limits
	// Transport reaches the process for health checks.
	Transport http.RoundTripper
	// Done is closed when the process has exited.
	Done <-chan struct{}
	// ExitSummary is available after Done closes.
	ExitSummary string
	// Output returns the last lines the process printed. It may be nil.
	Output func() []string
	// Stop waits for exit and releases resources.
	Stop func()
}

// Apps checks releases and asks init to activate the selected process.
type Apps struct {
	rollbackReady chan struct{}
	rollback      func(failed, reason string) error

	ctx   context.Context
	start func(id string, launch Launch) (*Process, error)
	// activation allows one switch at a time. Take it before mu.
	activation sync.Mutex
	// Release mu during health checks so crashed apps can restart.
	mu       sync.Mutex
	active   *app
	restarts atomic.Uint64
	serve    func(uint64, route.Limits)
}

type app struct {
	*Process
	id      string
	started time.Time
	health  deploy.Health
	// Only the active watcher accesses crash history across restarts.
	crashes *crashloop.Crashes
}

// Cancelling ctx stops health checks and restarts.
func New(ctx context.Context, start func(id string, launch Launch) (*Process, error)) *Apps {
	return &Apps{ctx: ctx, start: start, rollbackReady: make(chan struct{})}
}

// EnableRollback runs once after the deploy store has read its selection.
func (m *Apps) EnableRollback(revert func(failed, reason string) error) {
	m.rollback = revert
	close(m.rollbackReady)
}

// Boot starts the selected release without a health check.
func (m *Apps) Boot(id string, health deploy.Health, crashes *crashloop.Crashes) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	initial, err := m.launch(id, Launch{})
	if err != nil {
		return err
	}
	initial.health = health
	initial.crashes = crashes
	m.swap(initial)
	return nil
}

// Restarts counts restarts of the active release since boot or activation.
func (m *Apps) Restarts() uint64 {
	return m.restarts.Load()
}

// Serve reconciles routing on startup. A zero handle withdraws the old route.
func (m *Apps) Serve(activate func(uint64, route.Limits)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serve = activate
	if m.active == nil || m.active.exited() {
		activate(0, route.Limits{})
		return
	}
	activate(m.active.ID, m.active.Limits)
}

// Activate keeps the current app serving and restarting until the candidate passes
// health checks and persist saves the selection. Events identify the signer.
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
	candidate, err := m.launch(id, Launch{Candidate: true})
	if err != nil {
		reportFailedActivation(id, signer, 0, err, nil)
		return err
	}
	candidate.health = deploy.Health{Path: healthPath, Timeout: timeout}
	err = candidate.checkHealth(ctx, healthPath)
	if err != nil {
		output := candidate.reportOutput()
		go candidate.Stop()
		reportFailedActivation(id, signer, events.StatusCandidateHealthFailed, err, output)
		return err
	}
	err = m.promote(candidate, nil, persist)
	if err != nil {
		output := candidate.reportOutput()
		go candidate.Stop()
		reportFailedActivation(id, signer, 0, err, output)
		return err
	}
	log.Printf("GoHost deploy: activated release %s", id)
	events.Send(events.Event{Level: events.LevelInfo, Event: "deploy.activated", Message: "Release activated",
		Release: id, Status: events.StatusDeploymentActivated, Attributes: withSigner(nil, signer)})
	return nil
}

// promote saves the selection before asking init to switch traffic.
func (m *Apps) promote(candidate, replacing *app, persist func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.ctx.Err()
	if err != nil {
		return err
	}
	if candidate.exited() {
		return errors.New("candidate exited after its health check")
	}
	if replacing != nil && (m.active != replacing || replacing.exited()) {
		return errors.New("active app changed during helper update")
	}
	err = persist()
	if err != nil {
		return err
	}
	if replacing != nil {
		m.restarts.Add(1)
		candidate.crashes = replacing.crashes
	} else {
		m.restarts.Store(0)
		candidate.crashes = crashloop.Activated(time.Now())
	}
	m.swap(candidate)
	return nil
}

// Shutdown waits for activation before stopping routing and the app. Cancel the
// context first.
func (m *Apps) Shutdown() {
	m.activation.Lock()
	defer m.activation.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	active := m.active
	m.active = nil
	if active != nil {
		active.Stop()
	}
}

func reportFailedActivation(id string, signer deploy.Signer, status int, err error, output []string) {
	events.Send(events.Event{Level: events.LevelError, Event: "deploy.failed", Message: "Release was not activated",
		Release: id, Status: status, Attributes: withOutput(withSigner(events.ErrorAttributes(err), signer), output)})
}

// Automatic switches have no signer.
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

// Keep the last lines for crash and rejection events because routine output isn't
// retained.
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

func (m *Apps) launch(id string, launch Launch) (*app, error) {
	process, err := m.start(id, launch)
	if err != nil {
		return nil, err
	}
	return &app{Process: process, id: id, started: time.Now()}, nil
}

// Ask init to switch and retire the previous process while holding mu.
func (m *Apps) swap(next *app) {
	if m.serve != nil {
		m.serve(next.ID, next.Limits)
	}
	m.active = next
	go m.watch(next, next.crashes.Pending())
}

// Back off on restart and revert new releases that crash repeatedly.
func (m *Apps) watch(watched *app, pending bool) {
	// Init may have seen the threshold exit while the manager was down.
	if pending {
		m.revert(watched)
	}
	select {
	case <-m.ctx.Done():
		return
	case <-watched.Done:
	}
	uptime := time.Since(watched.started)
	// Init already withdrew the route if this was the active app.
	if m.isActive(watched) {
		events.Send(events.Event{Level: events.LevelWarn, Event: "supervisor.app_exited",
			Message: "App " + watched.ExitSummary, Release: watched.id, Attributes: withOutput(nil, watched.reportOutput())})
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

// If another activation is in progress, retry rollback on the next exit.
func (m *Apps) revert(crashing *app) {
	select {
	case <-m.ctx.Done():
		return
	case <-m.rollbackReady:
	}
	reason := fmt.Sprintf("crashed %d times within %s of activation", crashloop.Limit, crashloop.Window)
	log.Printf("GoHost app %s: %s, switching to the previous release", crashing.id, reason)
	events.Send(events.Event{Level: events.LevelError, Event: "supervisor.crash_loop",
		Message: "App keeps crashing, switching to the previous release", Release: crashing.id})
	// Must not hold mu here: the switch calls Activate.
	err := m.rollback(crashing.id, reason)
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

// Skip restart if another release has taken over.
func (m *Apps) restart(exited *app) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != exited || m.ctx.Err() != nil {
		return false, nil
	}
	next, err := m.launch(exited.id, Launch{})
	if err != nil {
		return false, err
	}
	next.health = exited.health
	next.crashes = exited.crashes
	m.restarts.Add(1)
	m.swap(next)
	return true, nil
}

// ActivateHelper tests the new helper with the running app's committed config.
func (m *Apps) ActivateHelper(name, id string, persist func() error) error {
	m.activation.Lock()
	defer m.activation.Unlock()
	m.mu.Lock()
	current := m.active
	m.mu.Unlock()
	if current == nil || !slices.Contains(current.Helpers, name) {
		return persist()
	}
	ctx, cancel := context.WithTimeout(m.ctx, current.health.Timeout)
	defer cancel()
	next, err := m.launch(current.id, Launch{Helper: name, HelperRelease: id})
	if err != nil {
		return err
	}
	next.health = current.health
	err = next.checkHealth(ctx, current.health.Path)
	if err == nil {
		err = m.promote(next, current, persist)
	}
	if err != nil {
		go next.Stop()
		return err
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_restarted",
		Message: "App restarted", Release: current.id})
	return nil
}

func (m *Apps) isActive(candidate *app) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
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
