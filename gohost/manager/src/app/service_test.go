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
		for _, tc := range []struct {
			start, exit bool
			want        error
		}{
			{false, false, failed}, {true, true, failed}, {true, false, nil},
		} {
			launch := make(chan error, 2)
			go func() {
				time.Sleep(5 * time.Second)
				if tc.start {
					launch <- nil
				}
				if !tc.start || tc.exit {
					launch <- failed
				}
			}()
			start := time.Now()
			err := waitForService(t.Context(), launch, time.Second)
			if err != tc.want || err == nil && time.Since(start) != 6*time.Second {
				t.Fatalf("start %t, exit %t: %v after %s", tc.start, tc.exit, err, time.Since(start))
			}
		}
	})
}
