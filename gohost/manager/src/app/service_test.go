package app

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestServiceSettlesAfterStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failed := errors.New("failed")
		launch := make(chan error, 2)
		wait := func() error { return waitForService(t.Context(), launch, time.Second) }
		time.AfterFunc(5*time.Second, func() { launch <- failed })
		if err := wait(); err != failed {
			t.Fatalf("slow launch failure: %v", err)
		}
		launch <- nil
		launch <- failed
		if err := wait(); err != failed {
			t.Fatalf("early exit: %v", err)
		}
		start := time.Now()
		time.AfterFunc(5*time.Second, func() { launch <- nil })
		if err := wait(); err != nil || time.Since(start) != 6*time.Second {
			t.Fatalf("settled after %s: %v", time.Since(start), err)
		}
	})
}
