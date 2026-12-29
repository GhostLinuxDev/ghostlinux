//go:build linux

package app

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

var builtTag string

// Confirming needs the app started and the deploy API listening, not a health check.
const trialLimit = time.Minute

// trialTimer is set only on a trial boot. Confirming the trial stops it.
var trialTimer *time.Timer

// limitTrial restarts an unconfirmed trial. GRUB has already cleared the trial
// flag, so the next boot uses the previous pair.
func limitTrial(stop context.CancelFunc) {
	trialTimer = time.AfterFunc(trialLimit, func() {
		log.Printf("GoHost init: the new release was not confirmed in %s, so the node restarts on the files it had", trialLimit)
		restarting.Store(true)
		stop()
	})
}

func triedRelease() bool {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log.Printf("GoHost init: read the kernel command line: %v", err)
		return false
	}
	for _, field := range strings.Fields(string(cmdline)) {
		if field == "gohost.try="+intent.ComponentRelease {
			log.Print("GoHost init: GRUB booted the new kernel and initramfs once")
			return true
		}
	}
	return false
}
