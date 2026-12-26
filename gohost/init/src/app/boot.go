//go:build linux

package app

import (
	"log"
	"os"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

var builtTag string

// triedRelease reports whether GRUB booted a new kernel and initramfs once,
// from gohost.try=release on the kernel command line.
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
