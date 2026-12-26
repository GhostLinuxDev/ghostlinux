//go:build linux

package app

import (
	"log"
	"syscall"
)

// fileLimit is how many files and connections GoHost may hold open, and each
// app, service and proxy it starts. The kernel gives PID 1 at most 4,096,
// which the proxy alone could use: it holds up to 2,000 clients on port
// 443, each of which may hold a connection to the app as well.
const fileLimit = 16384

// raiseFileLimit raises the limit on open files to fileLimit. Only root can
// raise the hard limit. Apps and services inherit the limit, since Go passes
// on a limit the program set itself.
func raiseFileLimit() {
	var limit syscall.Rlimit
	err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit)
	if err != nil {
		log.Printf("GoHost init: read the open file limit: %v", err)
		return
	}
	was := limit.Max
	if limit.Cur >= fileLimit {
		return
	}
	limit.Cur = fileLimit
	limit.Max = max(limit.Max, fileLimit)
	err = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit)
	if err != nil {
		log.Printf("GoHost init: raise the open file limit from %d: %v", was, err)
		return
	}
	log.Printf("GoHost init: open file limit raised from %d to %d", was, limit.Cur)
}
