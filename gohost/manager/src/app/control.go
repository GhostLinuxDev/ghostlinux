package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const releaseMount = "/store"

var host = control{replies: make(chan ipc.Message), children: make(map[uint64]*child)}

type child struct {
	ipc.Process
	done      chan struct{}
	output    io.Writer
	err       error
	inherited bool
	since     time.Time
	summary   string
	failures  int
}

type control struct {
	ipc.Writer
	calls        sync.Mutex
	replies      chan ipc.Message
	mu           sync.Mutex
	children     map[uint64]*child
	boot         ipc.Boot
	launchOutput io.Writer
}

func (h *control) read(in io.Reader) {
	r := bufio.NewReader(in)
	for {
		var m ipc.Message
		if err := ipc.Read(r, &m); err != nil {
			log.Fatalf("manager: lost init: %v", err)
		}
		h.mu.Lock()
		if m.Boot != nil {
			for _, p := range m.Boot.Processes {
				h.add(p).inherited = true
			}
		}
		if m.Process != nil {
			h.add(*m.Process).output = h.launchOutput
		}
		c := h.children[m.ID]
		if c != nil && len(m.Output) == 0 {
			c.finish(m)
			delete(h.children, m.ID)
		}
		if c != nil && c.output != nil && len(m.Output) > 0 {
			_, _ = c.output.Write(m.Output)
		}
		h.mu.Unlock()
		if m.ID == 0 {
			h.replies <- m
		}
	}
}

func (h *control) add(p ipc.Process) *child {
	c := &child{Process: p, done: make(chan struct{}), since: time.Now()}
	h.children[p.ID] = c
	return c
}

// An adopted process may have started before this manager.
func (c *child) finish(m ipc.Message) {
	c.failures = m.Failures
	reason := m.Error
	if reason == "" {
		reason = "exit status 0"
	} else {
		c.err = errors.New(reason)
	}
	c.summary = fmt.Sprintf("exited (%s), observed for %s", reason, time.Since(c.since).Round(time.Millisecond))
	if m.CPU != 0 || m.PeakRSSKiB != 0 {
		c.summary += fmt.Sprintf(", CPU %s, peak RSS %.1f MiB", m.CPU.Round(time.Millisecond), float64(m.PeakRSSKiB)/1024)
	}
	close(c.done)
}

func (h *control) call(q ipc.Request, tail ...[]byte) (ipc.Message, error) {
	return h.request(q, nil, tail...)
}

func (h *control) request(q ipc.Request, output io.Writer, tail ...[]byte) (ipc.Message, error) {
	h.calls.Lock()
	defer h.calls.Unlock()
	if q.Op == ipc.OpStart {
		h.mu.Lock()
		h.launchOutput = output
		h.mu.Unlock()
	}
	if err := h.Send(q, tail...); err != nil {
		log.Fatalf("manager: sending %s: %v", q.Op, err)
	}
	select {
	case r := <-h.replies:
		if r.Error != "" {
			return r, errors.New(r.Error)
		}
		return r, nil
	case <-time.After(ipc.ReplyTimeout):
		log.Fatalf("manager: init timed out on %s", q.Op)
	}
	panic("unreachable")
}

func (h *control) start(q ipc.Request, candidate bool, out io.Writer) (*child, error) {
	match, stale := h.adopt(q, candidate, out)
	if match != nil {
		return match, nil
	}
	if stale != nil {
		stale.stop()
	}
	r, err := h.request(q, out)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.children[r.Process.ID]
	if c == nil {
		return nil, errors.New("workload exited during launch")
	}
	return c, nil
}

func (c *child) stop() {
	_, err := host.call(ipc.Request{Op: ipc.OpStop, ID: c.ID})
	if err != nil {
		log.Print(err)
		return
	}
	<-c.done
}

func volumeSpace(name string) (int64, int64, bool) {
	m, err := host.call(ipc.Request{Op: ipc.OpSpace, Volume: name})
	return m.Size, m.Free, err == nil
}

func startFailed(id string) int {
	m, err := host.call(ipc.Request{Op: ipc.OpStartFailed, Release: id})
	if err != nil {
		log.Fatal(err)
	}
	return m.Failures
}

func activate(id uint64, limits route.Limits) int {
	m, err := host.call(ipc.Request{Op: ipc.OpActivate, ID: id, Limits: limits})
	if err != nil {
		// Let the watcher handle exits during persistence to preserve
		// crash history.
		host.mu.Lock()
		child := host.children[id]
		host.mu.Unlock()
		if id != 0 && child == nil {
			return 0
		}
		// The selection is durable. Reconcile with init on restart before
		// reporting success.
		log.Fatalf("activate app %d: %v", id, err)
	}
	return m.Failures
}
