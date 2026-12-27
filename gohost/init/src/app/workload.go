//go:build linux

package app

import (
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const retirement = 30 * time.Second

type appTrial struct {
	release  string
	deadline time.Duration
	failures int
}

func (t *appTrial) failed(release string) int {
	if t.release != release || t.deadline == 0 {
		return 0
	}
	if ipc.Uptime() <= t.deadline {
		t.failures++
	}
	return t.failures
}

type workload struct {
	ipc.Process
	cmd            *exec.Cmd
	done           chan struct{}
	once           sync.Once
	retiring       bool
	rollbackWindow time.Duration
}

func (c *workload) trial() appTrial {
	return appTrial{release: c.Release, deadline: ipc.Uptime() + c.rollbackWindow}
}

func (c *workload) stop() { c.once.Do(func() { stopChild("workload", c.cmd, c.done, shutdownWait) }) }

func (h *supervisor) shutdown() {
	h.mu.Lock()
	all := maps.Clone(h.children)
	h.mu.Unlock()
	for _, c := range all {
		go c.stop()
	}
	for _, c := range all {
		<-c.done
	}
}

// Use only supervisor handles. Switch and retire atomically even if the manager
// exits before reading the reply.
func (h *supervisor) activate(id uint64, limits route.Limits, reply *ipc.Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var target route.Target
	if id != 0 {
		c := h.children[id]
		// The selected candidate died during persistence. Keep serving the old
		// app while the manager retries the selected release.
		if id == h.lostID {
			h.trial, h.lostID = h.lostTrial, 0
			reply.Failures = h.trial.failures
			return nil
		}
		if c == nil || c.Service != "" || c.retiring || c.Port == 0 {
			return errors.New("not a live app")
		}
		target = route.Target{Port: c.Port, Limits: limits}
		if err := target.Validate(); err != nil {
			return err
		}
		// Consume the window once. Adoption, restarts and helper switches
		// must keep the original deadline even for the same release ID.
		if c.rollbackWindow > 0 {
			h.trial = c.trial()
			h.lostID = 0
			c.rollbackWindow = 0
		} else if h.trial.release != c.Release {
			h.trial = appTrial{}
		}
		reply.Failures = h.trial.failures
	}
	old := h.children[h.active]
	h.setRoute(id, target)
	if old != nil && old.ID != id {
		old.retiring = true
		go func() {
			select {
			case <-old.done:
			case <-time.After(retirement):
				old.stop()
			}
		}()
	}
	return nil
}

// Caller holds h.mu. The snapshot also seeds each new proxy.
func (h *supervisor) setRoute(id uint64, target route.Target) {
	h.active, h.target = id, target
	if h.sendRoute != nil {
		h.sendRoute(target)
	}
}

// Hold h.mu. Withdraw the port before notification and ignore superseded apps.
func (h *supervisor) exited(c *workload) (failures int) {
	delete(h.children, c.ID)
	if h.active == c.ID {
		failures = h.trial.failed(c.Release)
		h.setRoute(0, route.Target{})
	} else if c.rollbackWindow > 0 && !c.retiring {
		h.lostID, h.lostTrial = c.ID, c.trial()
		h.lostTrial.failures = 1
	}
	close(c.done)
	return failures
}

func (h *supervisor) stopWorkload(id uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.children[id]; c != nil && !c.retiring {
		c.retiring = true
		if h.active == id {
			h.setRoute(0, route.Target{})
		}
		go c.stop()
	}
}

// Only the manager session starts workloads. Concurrent exits can only free slots.
func (h *supervisor) canStart(service string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.children) >= 256 {
		return errors.New("workload limit reached")
	}
	for _, c := range h.children {
		if service != "" && c.Service == service {
			return errors.New("service still running")
		}
	}
	return nil
}

type reportOutput struct {
	h     *supervisor
	id    uint64
	ready <-chan struct{}
}

func (w reportOutput) Write(data []byte) (int, error) {
	<-w.ready
	w.h.mu.Lock()
	p := w.h.reports
	w.h.mu.Unlock()
	if p != nil {
		_ = p.Send(ipc.Message{ID: w.id, Output: data})
	}
	return len(data), nil
}

// Only init chooses the uid, namespace, executable, port and volume mount.
func (h *supervisor) start(q ipc.Request, out *ipc.Writer) error {
	if !apprelease.ValidName(q.Release) || len(q.Helpers) > apprelease.MaxHelpers || h.ctx.Err() != nil {
		return errors.New("invalid launch")
	}
	uid := uids.App
	if q.Service != "" {
		if !apprelease.ValidName(q.Service) || q.Config != nil || len(q.Helpers) > 0 {
			return errors.New("invalid service")
		}
		var err error
		uid, err = h.users.For(q.Service)
		if err != nil {
			return err
		}
	}
	if err := h.canStart(q.Service); err != nil {
		return err
	}
	if _, err := bootdisk.MountVolume(q.Volume, uid); err != nil {
		return err
	}
	h.next++
	c := &workload{Process: ipc.Process{ID: h.next, Release: q.Release, Service: q.Service, Spec: q.Spec()}, done: make(chan struct{})}
	var config string
	if q.Service != "" {
		c.cmd = sandbox.Service(q.Service, q.Release, uid, q.Volume)
	} else {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		c.rollbackWindow = q.RollbackWindow
		c.Port = l.Addr().(*net.TCPAddr).Port
		l.Close()
		// At boot the deploy API may not have bound its reserved port yet.
		if err := (route.Target{Port: c.Port}).Validate(); err != nil {
			return err
		}
		config, err = sandbox.StageConfig(q.Config, uid)
		if err != nil {
			return err
		}
		c.cmd = sandbox.App(q.Release, config, q.Volume, q.Helpers)
		c.cmd.Env = Environment(strconv.Itoa(c.Port))
	}
	ready := make(chan struct{})
	output := io.MultiWriter(h.console, reportOutput{h, c.ID, ready})
	c.cmd.Stdout, c.cmd.Stderr = output, output
	c.cmd.WaitDelay = time.Second
	if err := startChild(c.cmd); err != nil {
		if config != "" {
			_ = os.RemoveAll(config)
		}
		return err
	}
	h.mu.Lock()
	h.children[c.ID] = c
	h.mu.Unlock()
	if config != "" {
		go sandbox.ExpireConfig(config, c.done)
	}
	// The manager must receive the handle before any output or exit report.
	err := out.Send(ipc.Message{Process: &c.Process})
	close(ready)
	go func() {
		err := waitChild(c.cmd)
		m := ipc.Message{ID: c.ID}
		if state := c.cmd.ProcessState; state != nil {
			m.CPU = state.UserTime() + state.SystemTime()
			m.PeakRSSKiB = int64(state.SysUsage().(*syscall.Rusage).Maxrss)
		}
		if err != nil {
			m.Error = err.Error()
		}
		h.mu.Lock()
		m.Failures = h.exited(c)
		p := h.reports
		h.mu.Unlock()
		if p != nil {
			_ = p.Send(m)
		}
	}()
	return err
}
