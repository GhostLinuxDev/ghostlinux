package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ServesApp checks that a host runs the app ghost was run in.
func ServesApp(host, serves, app string) error {
	if serves == "" {
		return fmt.Errorf("%s has no settings yet; run: ghost enrol --host %s", host, host)
	}
	if serves != app {
		return fmt.Errorf("target serves app %q; expected %q", serves, app)
	}
	return nil
}

// nodeRestartDelay is how long a node waits after agreeing to restart before
// it starts to stop, so that its answer reaches ghost.
const nodeRestartDelay = 250 * time.Millisecond

// RestartTimes is how long one restart took, in milliseconds.
type RestartTimes struct {
	// Total is from the node agreeing to restart to its deploy API being
	// ready again.
	Total int64 `json:"total_ms"`
	// BeforeKernel is the time between the node stopping and its new kernel
	// starting: the firmware, GRUB and loading the boot files. ghost works it
	// out from the rest, so it is out by the time a request takes.
	BeforeKernel int64 `json:"before_kernel_ms"`
	BootTimes
}

// MeasureRestart works out how long a node took to restart. elapsed is from
// the node agreeing to restart to its answer with the status after.
func MeasureRestart(elapsed time.Duration, after Status) RestartTimes {
	boot, uptime := after.Boot, after.UptimeMS
	// The node answered some time after its deploy API was ready.
	total := elapsed.Milliseconds() - (uptime - boot.Ready())
	before := total - nodeRestartDelay.Milliseconds() - boot.Stopping - boot.Ready()
	return RestartTimes{Total: total, BeforeKernel: max(before, 0), BootTimes: boot}
}

// String gives the times for a person to read.
func (t RestartTimes) String() string {
	var stages []string
	if t.Stopping != 0 {
		stages = append(stages, fmt.Sprintf("stopping %.1fs", seconds(t.Stopping)),
			fmt.Sprintf("firmware and GRUB about %.1fs", seconds(t.BeforeKernel)))
	}
	stages = append(stages, fmt.Sprintf("kernel and DHCP %.1fs", seconds(t.Kernel)), fmt.Sprintf("disk %.1fs", seconds(t.Disk)),
		fmt.Sprintf("settings and app %.1fs", seconds(t.App)), fmt.Sprintf("deploy API %.1fs", seconds(t.API)))
	return fmt.Sprintf("back in %.1fs: %s", seconds(t.Total), strings.Join(stages, ", "))
}

func seconds(milliseconds int64) float64 {
	return float64(milliseconds) / 1000
}

// RestartPoll is shared by restart and upgrade. The first check waits twice as long.
var RestartPoll = time.Second

// WaitForRestart asks the node for its status until it answers from a boot
// that started after since, and returns it.
func (client *Client) WaitForRestart(ctx context.Context, since time.Time, poll time.Duration) (Status, error) {
	// The node is away while it restarts, so a failed request is no news.
	// A restart takes a few seconds, so the first question waits twice as
	// long as the rest.
	wait := time.NewTimer(2 * poll)
	defer wait.Stop()
	var last error
	for {
		select {
		case <-ctx.Done():
			if last == nil {
				last = errors.New("it has not restarted")
			}
			return Status{}, last
		case <-wait.C:
		}
		wait.Reset(poll)
		// A connection from before the restart would only time out.
		client.Close()
		// The node measures its uptime after the request is sent, so an uptime
		// shorter than the time from since to sending means it started after
		// since, however long the answer takes to arrive. It rounds its uptime
		// down to the millisecond, so the uptime is rounded up here.
		elapsed := time.Since(since)
		var after Status
		after, last = client.Status(ctx)
		if last != nil {
			continue
		}
		if time.Duration(after.UptimeMS+1)*time.Millisecond <= elapsed {
			return after, nil
		}
	}
}
