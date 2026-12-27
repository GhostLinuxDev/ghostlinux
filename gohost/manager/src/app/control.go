//go:build linux

package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/confinement"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const releaseMount = "/store"

var recentLogs = logbuffer.New(200)
var host = control{replies: make(chan ipc.Message), children: make(map[uint64]*child)}

type child struct {
	ipc.Process
	done    chan struct{}
	output  io.Writer
	err     error
	since   time.Time
	summary string
}

type control struct {
	ipc.Writer
	calls        sync.Mutex
	replies      chan ipc.Message
	mu           sync.Mutex
	children     map[uint64]*child
	boot         ipc.Boot
	inherited    []ipc.Process
	launchOutput io.Writer
}

func Run() {
	if err := confinement.Check("Manager", 65532); err != nil {
		log.Fatal(err)
	}
	log.SetOutput(io.MultiWriter(recentLogs.Writer(""), os.Stdout))
	host.Out = os.NewFile(3, "requests")
	go host.read(os.NewFile(4, "reports"))
	r, err := host.call(ipc.Request{Op: ipc.OpBoot, ID: ipc.Version})
	if err != nil || r.Boot == nil || r.Boot.Protocol != ipc.Version {
		log.Fatalf("manager: boot: %v", err)
	}
	host.boot = *r.Boot
	host.inherited = r.Boot.Processes
	for j, p := range host.inherited {
		if p.ID == host.boot.Active {
			host.inherited[0], host.inherited[j] = host.inherited[j], host.inherited[0]
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	runNode(ctx, stop)
	events.Flush(2 * time.Second)
	if restartRequested.Load() != 0 {
		recordStopping()
		if _, err := host.call(ipc.Request{Op: ipc.OpRestart}); err != nil {
			log.Print(err)
		}
	}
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
				h.add(p)
			}
		}
		if m.Process != nil {
			h.add(*m.Process)
			h.children[m.Process.ID].output = h.launchOutput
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

func (h *control) add(p ipc.Process) {
	h.children[p.ID] = &child{Process: p, done: make(chan struct{}), since: time.Now()}
}

// An adopted process may have started before this manager.
func (c *child) finish(m ipc.Message) {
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

func (h *control) start(q ipc.Request, out io.Writer) (*child, error) {
	spec := q.Spec()
	var stale *child
	h.mu.Lock()
	if !q.Candidate {
		for i, p := range h.inherited {
			c := h.children[p.ID]
			if c == nil {
				continue
			}
			if q.Service != "" && c.Service == q.Service && c.Spec != spec {
				stale = c
				h.inherited = append(h.inherited[:i], h.inherited[i+1:]...)
				break
			}
			if c.Spec == spec {
				h.inherited = append(h.inherited[:i], h.inherited[i+1:]...)
				c.output = out
				h.mu.Unlock()
				return c, nil
			}
		}
	}
	h.mu.Unlock()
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

func activate(id uint64, limits route.Limits) {
	if _, err := host.call(ipc.Request{Op: ipc.OpActivate, ID: id, Limits: limits}); err != nil {
		// Let the watcher handle exits during persistence to preserve
		// crash history.
		host.mu.Lock()
		child := host.children[id]
		host.mu.Unlock()
		if id != 0 && child == nil {
			return
		}
		// The selection is durable. Reconcile with init on restart before
		// reporting success.
		log.Fatalf("activate app %d: %v", id, err)
	}
}
