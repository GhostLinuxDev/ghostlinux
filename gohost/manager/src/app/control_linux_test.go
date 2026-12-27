package app

import (
	"testing"
	"testing/synctest"
	"time"

	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

func TestExitSummary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := control{children: make(map[uint64]*child)}
		for _, reason := range []string{"", "signal: killed", "exit status 2"} {
			h.add(ipc.Process{ID: 1})
			c := h.children[1]
			time.Sleep(1250 * time.Millisecond)
			c.finish(ipc.Message{Error: reason, CPU: 70 * time.Millisecond, PeakRSSKiB: 1536})
			<-c.done
			if reason == "" {
				if c.err != nil {
					t.Fatal(c.err)
				}
				reason = "exit status 0"
			} else if c.err == nil || c.err.Error() != reason {
				t.Fatalf("exit error %v, want %s", c.err, reason)
			}
			if want := "exited (" + reason + "), observed for 1.25s, CPU 70ms, peak RSS 1.5 MiB"; c.summary != want {
				t.Fatalf("exit summary %q, want %q", c.summary, want)
			}
		}
		h.add(ipc.Process{ID: 2})
		c := h.children[2]
		c.finish(ipc.Message{Error: "wait failed"})
		if c.summary != "exited (wait failed), observed for 0s" {
			t.Fatalf("missing usage reported as zero: %q", c.summary)
		}
	})
}
