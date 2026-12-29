//go:build linux

package app

import (
	"context"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// PID 1 must reap orphans that have no exec.Cmd waiting for them.
var direct = struct {
	sync.Mutex
	children map[int]*exec.Cmd
}{children: make(map[int]*exec.Cmd)}

func startChild(cmd *exec.Cmd) error {
	direct.Lock()
	defer direct.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	direct.children[cmd.Process.Pid] = cmd
	return nil
}

func waitChild(cmd *exec.Cmd) error {
	err := cmd.Wait()
	direct.Lock()
	if pid := cmd.Process.Pid; direct.children[pid] == cmd {
		delete(direct.children, pid)
	}
	direct.Unlock()
	return err
}

// Waiting for any child could steal a concurrent Cmd.Wait's exit status.
func reapOrphans(ctx context.Context) {
	exits := make(chan os.Signal, 1)
	signal.Notify(exits, syscall.SIGCHLD)
	defer signal.Stop(exits)
	for {
		select {
		case <-ctx.Done():
			return
		case <-exits:
			entries, _ := os.ReadDir("/proc")
			for _, e := range entries {
				pid, err := strconv.Atoi(e.Name())
				if err != nil || pid <= 1 {
					continue
				}
				direct.Lock()
				if direct.children[pid] == nil {
					_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
				}
				direct.Unlock()
			}
		}
	}
}

// killOrphans runs once init's own children have stopped. Processes they left
// behind could keep a volume from unmounting cleanly.
func killOrphans() {
	err := syscall.Kill(-1, syscall.SIGKILL)
	if err != nil {
		return // None are left.
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
		if err != nil {
			return // All have been reaped.
		}
		if pid == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	log.Print("GoHost init: some processes did not exit before the disks were unmounted")
}
