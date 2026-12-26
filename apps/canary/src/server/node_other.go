//go:build !linux

package server

import "runtime"

func readNode() nodeInfo {
	return nodeInfo{kernel: runtime.GOOS}
}
