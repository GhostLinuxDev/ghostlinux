// Package agent supervises GoHost background services.
package agent

import (
	"bytes"
	"context"
	"io"
	"log"
	"sync"
	"time"
)

const (
	firstDelay = 2 * time.Second
	maxDelay   = 5 * time.Minute
	settled    = time.Minute
)

// Supervisor runs one background service.
type Supervisor struct {
	// Name is what the service is called in GoHost's log and at the start of
	// each line it prints.
	Name string
	// RunOnce asks init to run the service and waits for its exit.
	RunOnce func(context.Context, io.Writer) error
	// Exited, when set, is called each time the service exits, before the
	// wait to restart it.
	Exited func(error)
	// Console receives the service's output. It stays out of the lines GoHost
	// keeps for ghost status.
	Console io.Writer
}

// Run restarts the service until ctx ends. The delay doubles after short
// runs and resets after the service has run for at least a minute.
func (s Supervisor) Run(ctx context.Context) {
	delay := firstDelay
	for ctx.Err() == nil {
		started := time.Now()
		w := &lineWriter{out: s.Console, prefix: s.Name + ": "}
		err := s.RunOnce(ctx, w)
		w.flush()
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= settled {
			delay = firstDelay
		}
		if s.Exited != nil {
			s.Exited(err)
		}
		log.Printf("GoHost %s: exited (%v). Restarting in %s.", s.Name, err, delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, maxDelay)
	}
}

// maxLine bounds a line with no end, so a service cannot fill memory.
const maxLine = 4096

// lineWriter writes whole lines to out, each after prefix.
type lineWriter struct {
	out     io.Writer
	prefix  string
	mu      sync.Mutex
	partial []byte
}

// Write never fails: a console that cannot be written to must not stop the
// service.
func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		chunk, rest, ended := bytes.Cut(p, []byte("\n"))
		p = rest
		w.partial = append(w.partial, chunk...)
		if ended || len(w.partial) >= maxLine {
			w.end()
		}
	}
	return n, nil
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.partial) > 0 {
		w.end()
	}
}

func (w *lineWriter) end() {
	line := make([]byte, 0, int64(len(w.prefix))+int64(len(w.partial))+1)
	line = append(line, w.prefix...)
	line = append(line, w.partial...)
	line = append(line, '\n')
	_, _ = w.out.Write(line)
	w.partial = w.partial[:0]
}
