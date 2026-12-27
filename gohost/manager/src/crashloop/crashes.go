// Package crashloop controls app restart delays and automatic rollback.
package crashloop

import "time"

const (
	// Restart delays double from FirstDelay to MaxDelay.
	FirstDelay = 2 * time.Second
	MaxDelay   = time.Minute
	// StableAfter resets the backoff after a healthy run.
	StableAfter = time.Minute
	// Revert after Limit exits within Window of activation.
	Limit  = 3
	Window = time.Minute
)

// Crashes tracks one release since activation or boot. Serialize access.
type Crashes struct {
	activated time.Time // zero for the release started at boot
	early     int
	delay     time.Duration
	settled   bool
}

// Booted enables backoff without rollback for the boot release.
func Booted() *Crashes { return &Crashes{} }

// Activated tracks a release that was switched in live at the given time.
func Activated(at time.Time) *Crashes { return &Crashes{activated: at} }

// Resume restores only the current boot's trial. Time spent without a
// manager counts against the original window.
func Resume(now time.Time, remaining time.Duration, exits int) *Crashes {
	if remaining <= 0 && exits < Limit {
		return Booted()
	}
	c := Activated(now.Add(remaining - Window))
	for range min(exits, Limit) {
		c.Record(c.activated, 0)
	}
	return c
}

func (c *Crashes) Pending() bool {
	return !c.settled && c.early >= Limit
}

// Record counts exits and launch failures and returns the restart delay and
// rollback decision. Rollback requests persist until Settle.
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
	return c.delay, c.Pending()
}

// Settle stops Record asking for the previous release.
func (c *Crashes) Settle() { c.settled = true }
