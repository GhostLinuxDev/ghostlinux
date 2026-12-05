// Package crashloop decides how PID 1 treats an app that keeps exiting.
package crashloop

import "time"

const (
	// FirstDelay is the wait before the first restart. It doubles after each
	// further exit, up to MaxDelay.
	FirstDelay = 2 * time.Second
	MaxDelay   = time.Minute
	// StableAfter is how long a process must run for the delay to start again
	// from FirstDelay.
	StableAfter = time.Minute
	// A release that exits Limit times within Window of its activation should
	// be replaced by the previous release.
	Limit  = 3
	Window = time.Minute
)

// Crashes records the exits of one release since it was activated or booted.
// It is not safe for concurrent use.
type Crashes struct {
	activated time.Time // zero for the release started at boot
	early     int
	delay     time.Duration
	settled   bool
}

// Booted tracks the release started at boot. It only sets restart delays and
// never asks for the previous release.
func Booted() *Crashes { return &Crashes{} }

// Activated tracks a release that was switched in live at the given time.
func Activated(at time.Time) *Crashes { return &Crashes{activated: at} }

// Record notes that the app exited, or failed to launch, at now after running
// for uptime. It returns how long to wait before the next start, and whether
// to switch back to the previous release. It keeps asking until Settle.
func (c *Crashes) Record(now time.Time, uptime time.Duration) (delay time.Duration, revert bool) {
	switch {
	case c.delay == 0 || uptime >= StableAfter:
		c.delay = FirstDelay
	default:
		c.delay = min(2*c.delay, MaxDelay)
	}
	if !c.activated.IsZero() && now.Sub(c.activated) <= Window {
		c.early++
	}
	return c.delay, !c.settled && c.early >= Limit
}

// Settle stops Record asking for the previous release.
func (c *Crashes) Settle() { c.settled = true }
