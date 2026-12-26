package crashloop

import (
	"testing"
	"time"
)

func TestDelayDoublesAndResetsAfterStableRun(t *testing.T) {
	c := Booted()
	now := time.Now()
	for _, seconds := range []int{2, 4, 8, 16, 32, 60, 60} {
		delay, revert := c.Record(now, 0)
		if delay != time.Duration(seconds)*time.Second || revert {
			t.Fatalf("Record = %s, %t; want %ds, false", delay, revert, seconds)
		}
	}
	if delay, _ := c.Record(now, StableAfter); delay != FirstDelay {
		t.Fatalf("delay after a stable run = %s", delay)
	}
}

func TestRevertAfterEarlyCrashes(t *testing.T) {
	start := time.Now()
	c := Activated(start)
	for i, want := range []bool{false, false, true} {
		if _, revert := c.Record(start.Add(time.Duration(i)*time.Second), time.Second); revert != want {
			t.Fatalf("crash %d: revert = %t", i+1, revert)
		}
	}
	// A request that could not start yet is repeated at later crashes.
	if _, revert := c.Record(start.Add(2*Window), time.Second); !revert {
		t.Fatal("unsettled revert was dropped")
	}
	c.Settle()
	if _, revert := c.Record(start.Add(3*Window), time.Second); revert {
		t.Fatal("settled revert was repeated")
	}
}

func TestLateCrashesDoNotRevert(t *testing.T) {
	start := time.Now()
	c := Activated(start)
	for _, after := range []time.Duration{time.Second, 2 * time.Second, Window + time.Second, 2 * Window} {
		if _, revert := c.Record(start.Add(after), time.Second); revert {
			t.Fatalf("crash after %s asked for a revert", after)
		}
	}
}
