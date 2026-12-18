// Package agent keeps a helper process running beside the app, such as a
// background service like DigitalOcean's metrics agent. The helper is no part of serving requests, so
// nothing waits for it: it is restarted when it exits, less and less often
// while it keeps failing.
package agent

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Supervisor runs one helper process.
type Supervisor struct {
	// Name is what the helper is called in GoHost's log and at the start of
	// each line it prints.
	Name string
	// Command returns a new process to start. It is called for every start,
	// and an error counts as an exit.
	Command func() (*exec.Cmd, error)
	// Exited, when set, is called each time the helper exits, before the
	// wait to restart it.
	Exited func(error)
	// Console receives the helper's output. It stays out of the lines GoHost
	// keeps for ghost status.
	Console io.Writer
	// The first restart comes after FirstDelay. Each one after waits twice as
	// long, up to MaxDelay, until the helper has run for Settled.
	FirstDelay, MaxDelay, Settled time.Duration
	// StopWait is how long the helper has to exit after SIGTERM.
	StopWait time.Duration
}

// Run starts the helper and restarts it until ctx ends, then stops it.
func (s Supervisor) Run(ctx context.Context) {
	delay := s.FirstDelay
	for ctx.Err() == nil {
		started := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if s.Exited != nil {
			s.Exited(err)
		}
		if time.Since(started) >= s.Settled {
			delay = s.FirstDelay
		}
		log.Printf("GoHost %s: exited (%v). Restarting in %s.", s.Name, err, delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, s.MaxDelay)
	}
}

// runOnce runs the helper until it exits or ctx ends.
func (s Supervisor) runOnce(ctx context.Context) error {
	cmd, err := s.Command()
	if err != nil {
		return err
	}
	// One writer for both, so that a single goroutine copies them.
	output := &lineWriter{out: s.Console, prefix: s.Name + ": "}
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Start()
	if err != nil {
		return err
	}
	log.Printf("GoHost %s: started (PID %d)", s.Name, cmd.Process.Pid)
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		output.flush()
		done <- err
	}()
	select {
	case err = <-done:
		return err
	case <-ctx.Done():
	}
	err = cmd.Process.Signal(syscall.SIGTERM)
	if err != nil && err != os.ErrProcessDone {
		log.Printf("GoHost %s: signal: %v", s.Name, err)
	}
	select {
	case err = <-done:
	case <-time.After(s.StopWait):
		_ = cmd.Process.Kill()
		err = <-done
	}
	return err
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
