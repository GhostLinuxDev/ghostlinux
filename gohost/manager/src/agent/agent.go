// Package agent supervises GoHost background services.
package agent

import (
	"context"
	"io"
	"log"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
)

const (
	firstDelay = 2 * time.Second
	maxDelay   = 5 * time.Minute
	settled    = time.Minute
)

// Supervisor runs one background service.
type Supervisor struct {
	// Name prefixes service log lines.
	Name string
	// RunOnce asks init to run the service and waits for its exit.
	RunOnce func(context.Context, io.Writer) error
	// Exited runs before each restart delay.
	Exited func(error)
	// Logs retains recent service output across restarts.
	Logs *logbuffer.Buffer
}

// Run restarts until cancellation. Backoff doubles after short runs and resets
// after a minute of uptime.
func (s Supervisor) Run(ctx context.Context) {
	delay := firstDelay
	for ctx.Err() == nil {
		started := time.Now()
		w := s.Logs.Writer(s.Name + ": ")
		err := s.RunOnce(ctx, w)
		w.Flush()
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
