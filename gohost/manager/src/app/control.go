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

const (
	releaseMount = "/store"
	restartDelay = 2 * time.Second
)

var recentLogs = logbuffer.New(200)
var host = control{replies: make(chan ipc.Message), children: make(map[uint64]*child)}

type child struct {
	ipc.Process
	done   chan struct{}
	output io.Writer
	err    error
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
	r, err := host.call(ipc.Request{Op: "boot", ID: ipc.Version})
	if err != nil || r.Boot == nil || r.Boot.Protocol != ipc.Version {
		log.Fatalf("manager: boot: %v", err)
	}
	host.boot = *r.Boot
	host.inherited = r.Boot.Processes
	target, _ := route.Read(route.Directory)
	for j, p := range host.inherited {
		if p.Port != 0 && p.Port == target.Port {
			host.inherited[0], host.inherited[j] = host.inherited[j], host.inherited[0]
		}
	}
	if host.boot.IPv4 != "" {
		os.Setenv("GOHOST_APP_IPV4", host.boot.IPv4)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	runNode(ctx, stop)
	events.Flush(2 * time.Second)
	if restartRequested.Load() != 0 {
		recordStopping()
		if _, err := host.call(ipc.Request{Op: "restart"}); err != nil {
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
			if m.Error != "" {
				c.err = errors.New(m.Error)
			}
			close(c.done)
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
	h.children[p.ID] = &child{Process: p, done: make(chan struct{})}
}

func (h *control) call(q ipc.Request, tail ...[]byte) (ipc.Message, error) {
	return h.request(q, nil, tail...)
}

func (h *control) request(q ipc.Request, output io.Writer, tail ...[]byte) (ipc.Message, error) {
	h.calls.Lock()
	defer h.calls.Unlock()
	if q.Op == "start" {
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
	case <-time.After(45 * time.Second):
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
	_, err := host.call(ipc.Request{Op: "stop", ID: c.ID})
	if err != nil {
		log.Print(err)
		return
	}
	<-c.done
}

func (c *child) retire(grace time.Duration) {
	_, err := host.call(ipc.Request{Op: "retire", ID: c.ID, Grace: grace})
	if err != nil {
		log.Print(err)
	}
}

func volumeSpace(name string) (int64, int64, bool) {
	m, err := host.call(ipc.Request{Op: "space", Volume: name})
	return m.Size, m.Free, err == nil
}

type publisher struct{}

func (publisher) Route(address string, limits route.Limits) {
	var port int
	if address != "" {
		if _, err := fmt.Sscanf(address, "127.0.0.1:%d", &port); err != nil {
			log.Fatal(err)
		}
	}
	if err := (route.Target{Port: port, Limits: limits}).Publish(route.Directory); err != nil {
		// Never retire the previous app after a failed publication. The next
		// manager reconciles the durable selection with live process handles.
		log.Fatalf("publish route: %v", err)
	}
}
