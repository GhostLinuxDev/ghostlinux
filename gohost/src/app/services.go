//go:build linux

package app

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/agent"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/outbound"
)

// servicesDir holds one release store per background service, beside the
// app's, on the boot disk.
var servicesDir = filepath.Join(releaseMount, "services")

// serviceUsers gives each background service a user of its own, kept until
// the node restarts.
var serviceUsers uids.Services

const (
	// serviceSettled is how long a service must run before its restart delay
	// starts again from restartDelay. An activation waits as long as its
	// signed intent says, up to a minute.
	serviceSettled = time.Minute
	// serviceMaxDelay is the longest wait between restarts.
	serviceMaxDelay = 5 * time.Minute
	// serviceLogLines is how many of a service's lines ghost status shows.
	serviceLogLines = 20
)

// service runs a background service: a release with no port and no health
// path, such as DigitalOcean's metrics agent. Its kind sets how it runs: as
// a user of its own, with an empty environment, in a mount namespace of its
// own with its release at /app. It shares the host's /proc. GoHost restarts
// it when it exits, waiting longer each time it keeps failing.
type service struct {
	name    string
	ctx     context.Context
	trust   deploy.Trust
	console io.Writer
	tail    *logbuffer.Buffer

	restarts atomic.Uint64

	// mu guards the running release.
	mu      sync.Mutex
	id      string
	cancel  context.CancelFunc
	done    chan struct{}
	exited  chan error
	started time.Time
}

func newService(ctx context.Context, name string, keys []ed25519.PublicKey, console io.Writer) *service {
	return &service{
		name: name, ctx: ctx, console: console, tail: logbuffer.New(serviceLogLines),
		trust: deploy.Trust{App: name, Kind: deploy.KindService, Keys: keys},
	}
}

// root is the service's release store.
func (s *service) root() string {
	return filepath.Join(servicesDir, s.name)
}

// Start checks release id and runs it.
func (s *service) Start(id string) error {
	err := s.trust.Verify(s.root(), id)
	if err != nil {
		return fmt.Errorf("verify release %s: %w", id, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
	s.run(id, false)
	return nil
}

// Activate stops the running release and starts id. Two releases of a
// service never run at once. If id exits before it has run for settle, the
// old release starts again.
func (s *service) Activate(id string, settle time.Duration, persist func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.id
	s.stop()
	s.run(id, true)
	timer := time.NewTimer(settle)
	defer timer.Stop()
	var err error
	select {
	case exitErr := <-s.exited:
		err = fmt.Errorf("release %s exited after %s: %v", id, time.Since(s.started).Round(time.Second), exitErr)
	case <-timer.C:
		err = persist()
	case <-s.ctx.Done():
		err = s.ctx.Err()
	}
	if err == nil {
		s.restarts.Store(0)
		return nil
	}
	s.stop()
	if old != "" && s.ctx.Err() == nil {
		s.run(old, false)
	}
	return err
}

// Stop stops the service.
func (s *service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}

func (s *service) Restarts() uint64 { return s.restarts.Load() }

func (s *service) Logs() []string { return s.tail.Lines() }

// run starts release id under a supervisor. A candidate, which an activation
// is trying, gets the outbound ports its deploy intent named, and any other
// start the ports the service was last activated with. The caller holds mu,
// and nothing is running.
func (s *service) run(id string, candidate bool) {
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	exited := make(chan error, 1)
	s.id, s.cancel, s.done, s.exited, s.started = id, cancel, done, exited, time.Now()
	s.restarts.Store(0)
	supervisor := agent.Supervisor{
		Name:    s.name,
		Console: io.MultiWriter(s.tail.Writer(""), s.console),
		Command: func() (*exec.Cmd, error) {
			// Checked at every start, as the app's release is.
			err := s.trust.Verify(s.root(), id)
			if err != nil {
				return nil, fmt.Errorf("verify release %s: %w", id, err)
			}
			// A user of its own, which is not the app's or another service's.
			uid, err := serviceUsers.For(s.name)
			if err != nil {
				return nil, fmt.Errorf("start %s: %w", s.name, err)
			}
			// Once an activation succeeds its list is the stored one, so a
			// candidate's later restarts read the same ports.
			ports, err := deploy.OutboundPorts(s.root(), candidate)
			if err != nil {
				return nil, fmt.Errorf("start %s: %w", s.name, err)
			}
			cmd := exec.Command("/init", "--release-service", s.name, id, strconv.Itoa(uid), outbound.Format(ports))
			cmd.Env = []string{}
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
			return cmd, nil
		},
		Exited: func(err error) {
			s.restarts.Add(1)
			select {
			case exited <- err:
			default:
			}
		},
		FirstDelay: restartDelay,
		MaxDelay:   serviceMaxDelay,
		Settled:    serviceSettled,
		StopWait:   shutdownWait,
	}
	go func() {
		supervisor.Run(ctx)
		close(done)
	}()
}

// stop stops the running release, if any, and waits for it. The caller
// holds mu.
func (s *service) stop() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	<-s.done
	s.id, s.cancel, s.done, s.exited = "", nil, nil, nil
}

// execServiceRelease runs in the child that a service's supervisor starts,
// as root in a new mount namespace, and becomes the service as the user its
// supervisor chose, able to connect to the TCP ports in allowed. A user that
// is not one for a service stops it here.
func execServiceRelease(name, id, user, allowed string) error {
	if !releaseID.MatchString(name) || !releaseID.MatchString(id) {
		return fmt.Errorf("invalid service or release ID")
	}
	uid, err := uids.Parse(user)
	if err != nil {
		return fmt.Errorf("start service %s: %w", name, err)
	}
	ports, err := outbound.Parse(allowed)
	if err != nil {
		return fmt.Errorf("start service %s: %w", name, err)
	}
	return execRelease(filepath.Join(servicesDir, name, "releases", id), "", uid, ports)
}
