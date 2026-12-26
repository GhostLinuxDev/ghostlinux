//go:build linux

package app

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

type workload struct {
	ipc.Process
	cmd      *exec.Cmd
	done     chan struct{}
	once     sync.Once
	retiring bool
}

func (c *workload) stop() { c.once.Do(func() { stopChild("workload", c.cmd, c.done, shutdownWait) }) }

func (h *supervisor) shutdown() {
	h.mu.Lock()
	var all []*workload
	for _, c := range h.children {
		all = append(all, c)
	}
	h.mu.Unlock()
	for _, c := range all {
		go c.stop()
	}
	for _, c := range all {
		<-c.done
	}
}

func (h *supervisor) retire(q ipc.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.children[q.ID]
	if c == nil {
		return nil
	}
	if q.Op == "stop" {
		go c.stop()
		return nil
	}
	if q.Grace != ipc.Retirement || c.Service != "" {
		return errors.New("invalid retirement")
	}
	if !c.retiring {
		c.retiring = true
		go func() {
			select {
			case <-c.done:
			case <-time.After(q.Grace):
				c.stop()
			}
		}()
	}
	return nil
}

type reportOutput struct {
	h  *supervisor
	id uint64
}

func (w reportOutput) Write(data []byte) (int, error) {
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
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.children) >= 256 {
		return errors.New("workload limit reached")
	}
	if q.Service != "" {
		for _, current := range h.children {
			if current.Service == q.Service {
				return errors.New("service still running")
			}
		}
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
		c.Port = l.Addr().(*net.TCPAddr).Port
		l.Close()
		config, err = sandbox.StageConfig(q.Config, uid)
		if err != nil {
			return err
		}
		c.cmd = sandbox.App(q.Release, config, q.Volume, q.Helpers)
		c.cmd.Env = Environment(strconv.Itoa(c.Port))
	}
	output := io.MultiWriter(h.console, reportOutput{h, c.ID})
	c.cmd.Stdout, c.cmd.Stderr = output, output
	c.cmd.WaitDelay = time.Second
	if err := startChild(c.cmd); err != nil {
		if config != "" {
			_ = os.RemoveAll(config)
		}
		return err
	}
	h.children[c.ID] = c
	if config != "" {
		go sandbox.ExpireConfig(config, c.done)
	}
	go func() {
		err := waitChild(c.cmd)
		m := ipc.Message{ID: c.ID}
		if err != nil {
			m.Error = err.Error()
		}
		h.mu.Lock()
		delete(h.children, c.ID)
		close(c.done)
		p := h.reports
		h.mu.Unlock()
		if p != nil {
			_ = p.Send(m)
		}
	}()
	return out.Send(ipc.Message{Process: &c.Process})
}
