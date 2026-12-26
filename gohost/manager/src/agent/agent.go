// Package agent supervises GoHost child processes and their shutdown.
package agent

import (
	"bytes"
	"context"
	"io"
	"log"
	"sync"
	"time"
)

// Supervisor runs one helper process.
type Supervisor struct {
	// Name is what the helper is called in GoHost's log and at the start of
	// each line it prints.
	Name string
	// RunOnce asks init to run the service and waits for its exit.
	RunOnce func(context.Context, io.Writer) error
	// Exited, when set, is called each time the helper exits, before the
	// wait to restart it.
	Exited func(error)
	// Console receives the helper's output. It stays out of the lines GoHost
	// keeps for ghost status.
	Console io.Writer
	Retry   Retry
}

// Run starts the helper and restarts it until ctx ends, then stops it.
func (s Supervisor) Run(ctx context.Context) {
	s.Retry.Run(ctx, s.runOnce, func(err error, delay time.Duration) {
		if s.Exited != nil {
			s.Exited(err)
		}
		log.Printf("GoHost %s: exited (%v). Restarting in %s.", s.Name, err, delay)
	})
}

// Retry doubles the delay after short runs, up to MaxDelay.
type Retry struct{ FirstDelay, MaxDelay, Settled time.Duration }

func (r Retry) Run(ctx context.Context, run func(context.Context) error, exited func(error, time.Duration)) {
	delay := r.FirstDelay
	for ctx.Err() == nil {
		started := time.Now()
		err := run(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= r.Settled {
			delay = r.FirstDelay
		}
		exited(err, delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, r.MaxDelay)
	}
}

// runOnce runs the helper until it exits or ctx ends.
func (s Supervisor) runOnce(ctx context.Context) error {
	w := &lineWriter{out: s.Console, prefix: s.Name + ": "}
	defer w.flush()
	return s.RunOnce(ctx, w)
}

// maxLine bounds a line with no end, so a helper cannot fill memory.
const maxLine = 4096

// lineWriter writes whole lines to out, each after prefix.
type lineWriter struct {
	out     io.Writer
	prefix  string
	mu      sync.Mutex
	partial []byte
}

// Write never fails: a console that cannot be written to must not stop the
// helper.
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
