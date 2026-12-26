package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var build, exitAfter string

// Return "none" if no other workload is running, "denied" if isolated,
// or the operations that unexpectedly succeeded.
func appAccess() string {
	entries, _ := os.ReadDir("/proc")
	found, allowed := 0, []string{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		dir := "/proc/" + entry.Name()
		// A release runs as /app/app. Before that its process is still root.
		command, _ := os.ReadFile(dir + "/cmdline")
		info, err := os.Stat(dir)
		if err != nil || strings.TrimRight(string(command), "\x00") != "/app/app" {
			continue
		}
		owner, _ := info.Sys().(*syscall.Stat_t)
		if owner == nil || owner.Uid == 0 || int(owner.Uid) == os.Getuid() {
			continue
		}
		found++
		_, err = os.ReadFile(dir + "/environ")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("environ(%v)", err))
		}
		_, err = os.ReadDir(dir + "/root")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("root(%v)", err))
		}
		_, err = os.Open(dir + "/mem")
		if !errors.Is(err, fs.ErrPermission) {
			allowed = append(allowed, fmt.Sprintf("mem(%v)", err))
		}
		err = syscall.Kill(pid, 0)
		if err != syscall.EPERM {
			allowed = append(allowed, fmt.Sprintf("signal(%v)", err))
		}
	}
	switch {
	case len(allowed) != 0:
		return strings.Join(allowed, "+")
	case found == 0:
		return "none"
	}
	return "denied"
}

func main() {
	comm, err := os.ReadFile("/proc/1/comm")
	proc := strings.TrimSpace(string(comm))
	if err != nil {
		proc = err.Error()
	}
	// At boot the app may still be starting, so look for it for a moment.
	access := appAccess()
	for range 25 {
		if access != "none" {
			break
		}
		time.Sleep(20 * time.Millisecond)
		access = appAccess()
	}
	// A service that names no volume has no /data, whatever the app has.
	data := "present"
	_, err = os.Stat("/data")
	if errors.Is(err, fs.ErrNotExist) {
		data = "absent"
	}
	fmt.Printf("sleeper %s uid=%d env=%d pid1=%s app=%s data=%s\n", build, os.Getuid(), len(os.Environ()), proc, access, data)
	if exitAfter != "" {
		delay, _ := time.ParseDuration(exitAfter)
		time.Sleep(delay)
		os.Exit(1)
	}
	// An empty select would trigger Go's deadlock detector.
	for {
		time.Sleep(time.Hour)
	}
}
