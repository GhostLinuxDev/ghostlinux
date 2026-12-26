//go:build linux

package app

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
)

// Direct children belong to their exec.Cmd. PID 1 also inherits children
// orphaned by a release, for which no exec.Cmd will ever call Wait.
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

// Never wait for an arbitrary child. That could steal an exit status
// from a concurrent Cmd.Wait and break service supervision.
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
