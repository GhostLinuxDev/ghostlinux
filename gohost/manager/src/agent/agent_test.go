package agent

import (
	"context"
	"io"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/logbuffer"
)

func TestRunRestartsAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		starts, exits := 0, 0
		supervisor := Supervisor{
			Name: "helper",
			Logs: logbuffer.New(3),
			RunOnce: func(ctx context.Context, w io.Writer) error {
				starts++
				if starts < 3 {
					io.WriteString(w, "failing")
					return io.ErrUnexpectedEOF
				}
				io.WriteString(w, "run")
				io.WriteString(w, "ning\n")
				<-ctx.Done()
				return ctx.Err()
			},
			Exited: func(error) { exits++ },
		}
		supervisor.Run(ctx)
		want := []string{"helper: failing", "helper: failing", "helper: running"}
		if got := supervisor.Logs.Lines(); !slices.Equal(got, want) {
			t.Errorf("logs %q, want %q", got, want)
		}
		if exits != 2 {
			t.Errorf("%d exits reported, want 2", exits)
		}
	})
}

func TestRestartDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// Repeated failures reach the cap. A minute of uptime resets it.
		wait := []int{0, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 2}
		last := time.Now()
		supervisor := Supervisor{Name: "helper", Logs: logbuffer.New(0)}
		supervisor.RunOnce = func(context.Context, io.Writer) error {
			if len(wait) == 0 {
				t.Fatal("restarted after cancellation")
			}
			if got, want := time.Since(last), time.Duration(wait[0])*time.Second; got != want {
				t.Fatalf("restart delay %s, want %s", got, want)
			}
			wait = wait[1:]
			if len(wait) == 1 {
				time.Sleep(time.Minute)
			}
			if len(wait) == 0 {
				time.AfterFunc(time.Second, cancel)
			}
			last = time.Now()
			return os.ErrNotExist
		}
		supervisor.Run(ctx)
		if len(wait) != 0 || time.Since(last) != time.Second {
			t.Fatal("supervisor did not stop during the last restart delay")
		}
	})
}
