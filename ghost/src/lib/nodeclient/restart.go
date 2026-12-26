package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Allow the restart acknowledgement to reach ghost before shutdown.
const nodeRestartDelay = 250 * time.Millisecond

// RestartTimes is how long one restart took, in milliseconds.
type RestartTimes struct {
	// Total spans restart acknowledgement to API readiness.
	Total int64 `json:"total_ms"`
	// BeforeKernel estimates firmware, GRUB and boot file loading time. Its
	// error includes request latency.
	BeforeKernel int64 `json:"before_kernel_ms"`
	BootTimes
}

// MeasureRestart measures from acknowledgement to the next status reply.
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

// WaitForRestart polls until a boot started after since.
func (client *Client) WaitForRestart(ctx context.Context, since time.Time, poll time.Duration) (Status, error) {
	// Expect connection failures during reboot and delay the first poll.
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
		// Compare uptime with time at request send to exclude response
		// latency. Round up to compensate for the node's millisecond
		// truncation.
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
