package crashloop

import (
	"testing"
	"time"
)

func TestDelayDoublesAndResetsAfterStableRun(t *testing.T) {
	var delay time.Duration
	for _, seconds := range []int{2, 4, 8, 16, 32, 60, 60} {
		delay = Delay(delay, 0, AppMaxDelay)
		if delay != time.Duration(seconds)*time.Second {
			t.Fatalf("delay = %s, want %ds", delay, seconds)
		}
	}
	if got := Delay(delay, time.Minute, AppMaxDelay); got != FirstDelay {
		t.Fatalf("delay after a stable run = %s", got)
	}
}
