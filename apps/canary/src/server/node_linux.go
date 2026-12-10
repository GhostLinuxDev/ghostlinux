package server

import (
	"syscall"
	"time"
)

func readNode() nodeInfo {
	var node nodeInfo
	var name syscall.Utsname
	err := syscall.Uname(&name)
	if err != nil {
		node.kernel = "unknown"
	} else {
		node.kernel = "Linux " + utsString(name.Release[:]) + " " + utsString(name.Machine[:])
	}
	var info syscall.Sysinfo_t
	err = syscall.Sysinfo(&info)
	if err != nil {
		return node
	}
	unit := uint64(info.Unit)
	if unit == 0 {
		unit = 1
	}
	node.uptime = time.Duration(info.Uptime) * time.Second
	node.totalMemory = uint64(info.Totalram) * unit
	node.freeMemory = uint64(info.Freeram) * unit
	return node
}

// utsString reads a field of uname, which ends at its first zero byte.
func utsString[T int8 | uint8](field []T) string {
	b := make([]byte, 0, len(field))
	for _, c := range field {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
