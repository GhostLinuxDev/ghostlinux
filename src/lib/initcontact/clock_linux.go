package initcontact

import (
	"syscall"
	"time"
	"unsafe"
)

// clockBoottime is Linux's clock of the time since the kernel started.
const clockBoottime = 7

// Uptime returns how long the kernel has run. Unlike the wall clock it needs
// no time server and does not jump.
func Uptime() time.Duration {
	var now syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&now)), 0)
	if errno != 0 {
		return 0
	}
	return time.Duration(now.Nano())
}
