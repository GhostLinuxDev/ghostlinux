//go:build linux

package app

import (
	"log"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

// restartRequested records uptime in nanoseconds at restart request, or zero.
var restartRequested atomic.Int64

type bootClock struct {
	times deploy.BootTimes
	last  time.Duration
}

// A zero stopping time means the previous shutdown duration is unknown.
func newBootClock(stopping int64) *bootClock {
	b := host.boot
	return &bootClock{times: deploy.BootTimes{Stopping: stopping, Kernel: b.Started.Milliseconds(), Disk: (b.Mounted - b.Started).Milliseconds()}, last: b.Mounted}
}

// stage returns elapsed milliseconds and starts the next interval.
func (c *bootClock) stage() int64 {
	now := ipc.Uptime()
	elapsed := now - c.last
	c.last = now
	return elapsed.Milliseconds()
}

// log writes the boot's times to the console.
func (c *bootClock) log() {
	t := c.times
	log.Printf("GoHost manager: up %.1fs after the kernel started: kernel %.1fs, disk %.1fs, settings and app %.1fs, deploy API %.1fs",
		c.last.Seconds(), seconds(t.Kernel), seconds(t.Disk), seconds(t.App), seconds(t.API))
	if t.Stopping != 0 {
		log.Printf("GoHost manager: the last run took %.1fs to stop before its restart", seconds(t.Stopping))
	}
}

func seconds(milliseconds int64) float64 {
	return float64(milliseconds) / 1000
}

// Record shutdown duration just before unmount so the next boot can report it.
func recordStopping() {
	requested := restartRequested.Load()
	if requested == 0 {
		return
	}
	err := deploy.WriteStopping(releaseMount, ipc.Uptime()-time.Duration(requested))
	if err != nil {
		log.Printf("GoHost manager: record how long stopping took: %v", err)
	}
}
