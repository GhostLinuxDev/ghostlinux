//go:build !linux

package server

import "runtime"

// readNode knows only the system's name off Linux, as when the canary is
// run on the Mac.
func readNode() nodeInfo {
	return nodeInfo{kernel: runtime.GOOS}
}
