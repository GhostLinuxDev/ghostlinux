// Package crashloop controls restart delays and app rollback.
package crashloop

import "time"

const (
	FirstDelay  = 2 * time.Second
	AppMaxDelay = time.Minute
	// Revert after Limit exits within Window of activation.
	Limit  = 3
	Window = time.Minute
)

// Delay doubles the restart delay until a stable run resets it.
func Delay(previous, uptime, limit time.Duration) time.Duration {
	if previous == 0 || uptime >= time.Minute {
		return FirstDelay
	}
	return min(2*previous, limit)
}
