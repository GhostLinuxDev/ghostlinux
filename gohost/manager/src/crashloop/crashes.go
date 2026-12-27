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

// Delay doubles the restart delay until a stable run resets it.
func Delay(previous, uptime time.Duration) time.Duration {
	if previous == 0 || uptime >= StableAfter {
		return FirstDelay
	}
	return min(2*previous, MaxDelay)
}
