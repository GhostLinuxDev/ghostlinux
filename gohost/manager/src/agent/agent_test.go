package agent

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestRunRestartsAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var out bytes.Buffer
		starts, exits := 0, 0
		supervisor := Supervisor{
			Name:    "helper",
			Console: &out,
			RunOnce: func(ctx context.Context, w io.Writer) error {
				starts++
				if starts < 3 {
					io.WriteString(w, "failing")
					return io.ErrUnexpectedEOF
				}
				io.WriteString(w, "running\n")
				<-ctx.Done()
				return ctx.Err()
			},
			Exited: func(error) { exits++ },
		}
		supervisor.Run(ctx)
		if want := "helper: failing\nhelper: failing\nhelper: running\n"; out.String() != want {
			t.Errorf("console %q, want %q", out.String(), want)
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
		supervisor := Supervisor{Name: "helper", Console: io.Discard}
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

func TestLineWriter(t *testing.T) {
	var out bytes.Buffer
	writer := &lineWriter{out: &out, prefix: "a: "}
	for _, part := range []string{"one\ntw", "o\n", "\n", "three"} {
		writer.Write([]byte(part))
	}
	writer.flush()
	writer.Write([]byte(strings.Repeat("x", maxLine+1) + "\n"))
	want := "a: one\na: two\na: \na: three\na: " + strings.Repeat("x", maxLine+1) + "\n"
	if out.String() != want {
		t.Errorf("wrote %.80q, want %.80q", out.String(), want)
	}
}
