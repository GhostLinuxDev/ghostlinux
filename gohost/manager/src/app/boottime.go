//go:build linux

package app

import (
	"log"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

// restartRequested is the uptime at which the node was asked to restart, in
// nanoseconds, or zero.
var restartRequested atomic.Int64

// bootClock times the stages of a node's boot, each from the end of the one
// before.
type bootClock struct {
	times deploy.BootTimes
	last  time.Duration
}

// newBootClock starts timing a boot that followed a stop of stopping
// milliseconds, or of an unknown time when it is zero.
func newBootClock(stopping int64) *bootClock {
	b := host.boot
	return &bootClock{times: deploy.BootTimes{Stopping: stopping, Kernel: b.Started.Milliseconds(), Disk: (b.Mounted - b.Started).Milliseconds()}, last: b.Mounted}
}

// stage returns the milliseconds since the last stage ended, and starts the
// next.
func (c *bootClock) stage() int64 {
	now := ipc.Uptime()
	elapsed := now - c.last
	c.last = now
	return elapsed.Milliseconds()
}

// log writes the boot's times to the console.
func (c *bootClock) log() {
	t := c.times
	log.Printf("GoHost init: up %.1fs after the kernel started: kernel %.1fs, disk %.1fs, settings and app %.1fs, deploy API %.1fs",
		c.last.Seconds(), seconds(t.Kernel), seconds(t.Disk), seconds(t.App), seconds(t.API))
	if t.Stopping != 0 {
		log.Printf("GoHost init: the last run took %.1fs to stop before its restart", seconds(t.Stopping))
	}
}

func seconds(milliseconds int64) float64 {
	return float64(milliseconds) / 1000
}

// recordStopping writes how long the node took to stop, from the restart
// request to now, to the boot disk for the next boot to report. Call it just
// before the disk is unmounted.
func recordStopping() {
	requested := restartRequested.Load()
	if requested == 0 {
		return
	}
	err := deploy.WriteStopping(releaseMount, ipc.Uptime()-time.Duration(requested))
	if err != nil {
		log.Printf("GoHost init: record how long stopping took: %v", err)
	}
}
