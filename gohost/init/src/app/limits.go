//go:build linux

package app

import (
	"log"
	"syscall"
)

// PID 1's default 4,096 descriptors barely cover 2,000 proxy clients with one
// upstream connection each.
const fileLimit = 16384

// Raise the hard limit as root before starting children so they inherit it.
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
