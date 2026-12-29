package app

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestTrialRestartsUnlessConfirmed(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			defer func() {
				trialTimer = nil
				restarting.Store(false)
			}()
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			limitTrial(stop)
			time.Sleep(trialLimit - time.Second)
			if ctx.Err() != nil {
				t.Fatal("restarted before the limit")
			}
			if confirmed {
				trialTimer.Stop()
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if restarting.Load() == confirmed || (ctx.Err() == nil) != confirmed {
				t.Fatalf("confirmed %v: restarting %v, stopped %v", confirmed, restarting.Load(), ctx.Err() != nil)
			}
		})
	}
}
