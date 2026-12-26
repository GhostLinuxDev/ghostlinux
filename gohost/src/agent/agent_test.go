package agent

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// console collects output from the supervisor's goroutines.
type console struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (c *console) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text.Write(p)
}

func (c *console) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text.String()
}

func TestRunRestartsAndStops(t *testing.T) {
	out := &console{}
	var lock sync.Mutex
	starts, exits := 0, 0
	supervisor := Supervisor{
		Name:    "helper",
		Console: out,
		Command: func() (*exec.Cmd, error) {
			lock.Lock()
			defer lock.Unlock()
			starts++
			// The first two exit at once. The third runs until it is stopped.
			if starts < 3 {
				return exec.Command("sh", "-c", "echo failing; exit 1"), nil
			}
			return exec.Command("sh", "-c", "echo running; exec sleep 60"), nil
		},
		Exited: func(error) {
			lock.Lock()
			defer lock.Unlock()
			exits++
		},
		Retry: Retry{FirstDelay: time.Millisecond, MaxDelay: 4 * time.Millisecond,
			Settled: time.Hour}, StopWait: 5 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		supervisor.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "helper: running\n") {
		if time.Now().After(deadline) {
			t.Fatalf("the third start never printed: %q", out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	want := "helper: failing\nhelper: failing\nhelper: running\n"
	if out.String() != want {
		t.Errorf("console %q, want %q", out.String(), want)
	}
	// A stop is not an exit.
	if exits != 2 {
		t.Errorf("%d exits reported, want 2", exits)
	}
}

func TestRunWithNoBinary(t *testing.T) {
	supervisor := Supervisor{
		Name:    "helper",
		Console: &console{},
		Command: func() (*exec.Cmd, error) { return exec.Command("/no/such/helper"), nil },
		Retry: Retry{FirstDelay: time.Millisecond, MaxDelay: time.Millisecond,
			Settled: time.Hour}, StopWait: time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		supervisor.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
}

func TestLineWriter(t *testing.T) {
	var out bytes.Buffer
	writer := &lineWriter{out: &out, prefix: "a: "}
	for _, part := range []string{"one\ntw", "o\n", "\n", "three"} {
		writer.Write([]byte(part))
	}
	writer.flush()
	writer.Write([]byte(strings.Repeat("x", maxLine+1) + "\n"))
	want := "a: one\na: two\na: \na: three\na: " + strings.Repeat("x", maxLine+1) + "\n"
	if out.String() != want {
		t.Errorf("wrote %.80q, want %.80q", out.String(), want)
	}
}
