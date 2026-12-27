package app

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/agent"
	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// serviceLogLines is how many of a service's lines ghost status shows.
const serviceLogLines = 20

// Services have their own UID, mount namespace and empty environment but share the
// host's /proc. They have no port or health path and restart with backoff.
type service struct {
	name  string
	ctx   context.Context
	trust deploy.Trust
	tail  *logbuffer.Buffer

	restarts atomic.Uint64

	// mu guards the running release.
	mu     sync.Mutex
	id     string
	cancel context.CancelFunc
	done   chan struct{}
}

func NewService(ctx context.Context, name string, keyring *keys.Keyring) *service {
	return &service{
		name: name, ctx: ctx, tail: logbuffer.New(serviceLogLines),
		trust: deploy.Trust{App: name, Kind: deploy.KindService, Keyring: keyring},
	}
}

// root is the service's release store.
func (s *service) root() string {
	return filepath.Join(releaseMount+"/services", s.name)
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
	s.run(id, nil)
	return nil
}

// Activate stops the old release first and restores it if id exits too soon.
func (s *service) Activate(id string, settle time.Duration, persist func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.id
	s.stop()
	launch := make(chan error, 2)
	s.run(id, launch)
	err := waitForService(s.ctx, launch, settle)
	if err == nil {
		err = persist()
	}
	if err == nil {
		s.restarts.Store(0)
		return nil
	}
	s.stop()
	if old != "" && s.ctx.Err() == nil {
		s.run(old, nil)
	}
	return err
}

// A successful start sends nil. A failed start or an early exit sends an error.
func waitForService(ctx context.Context, launch <-chan error, settle time.Duration) error {
	var timer <-chan time.Time
	for {
		select {
		case err := <-launch:
			if err != nil {
				return err
			}
			timer = time.After(settle)
		case <-timer:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Stop stops the service.
func (s *service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}

func (s *service) Restarts() uint64 { return s.restarts.Load() }

func (s *service) Logs() []string { return s.tail.Lines() }

// The caller holds mu with no service running.
func (s *service) run(id string, launch chan<- error) {
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.id, s.cancel, s.done = id, cancel, done
	s.restarts.Store(0)
	var summary string
	supervisor := agent.Supervisor{
		Name: s.name,
		Logs: s.tail,
		RunOnce: func(ctx context.Context, output io.Writer) error {
			if err := s.trust.Verify(s.root(), id); err != nil {
				return fmt.Errorf("verify release %s: %w", id, err)
			}
			candidate := launch != nil
			volume, err := deploy.VolumeName(s.root(), candidate)
			if err != nil {
				return err
			}
			c, err := host.start(ipc.Request{Op: ipc.OpStart, Service: s.name, Release: id, Volume: volume}, candidate, output)
			if err != nil {
				return err
			}
			if candidate {
				launch <- nil
			}
			select {
			case <-ctx.Done():
				c.stop()
				return nil
			case <-c.done:
				summary = c.summary
				return c.err
			}
		},
		Exited: func(err error) {
			if summary != "" {
				err = fmt.Errorf("release %.12s %s", id, summary)
				fmt.Fprintf(s.tail.Writer(""), "GoHost service %.12s %s\n", id, summary)
				summary = ""
			}
			s.restarts.Add(1)
			if launch != nil {
				launch <- err
				launch = nil
			}
		},
	}
	go func() {
		supervisor.Run(ctx)
		close(done)
	}()
}

// The caller holds mu until the service exits.
func (s *service) stop() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	<-s.done
	s.id, s.cancel, s.done = "", nil, nil
}
