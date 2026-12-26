// Package agent supervises GoHost child processes and their shutdown.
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

const (
	RestartDelay = 2 * time.Second
	ShutdownWait = 5 * time.Second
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
	Retry   Retry
	// StopWait is how long the helper has to exit after SIGTERM.
	StopWait time.Duration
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
	return Stop(s.Name, cmd, done, s.StopWait)
}

// Stop requests a graceful exit, then kills and reaps an unresponsive
// child. The caller owns the wait channel or listens for its closure.
func Stop[T any](name string, cmd *exec.Cmd, done <-chan T, wait time.Duration) T {
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		log.Printf("GoHost %s: signal: %v", name, err)
	}
	select {
	case result := <-done:
		return result
	case <-time.After(wait):
		log.Printf("GoHost %s: did not stop in time, sending SIGKILL", name)
		_ = cmd.Process.Kill()
		return <-done
	}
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
