package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func TestActivateAndRecover(t *testing.T) {
	first := &workload{Process: ipc.Process{ID: 1, Port: 32001}, done: make(chan struct{})}
	next := &workload{Process: ipc.Process{ID: 2, Port: 32002, Release: "v2"}, done: make(chan struct{}), rollbackWindow: time.Minute}
	service := &workload{Process: ipc.Process{ID: 3, Service: "db"}}
	h := supervisor{children: map[uint64]*workload{1: first, 2: next, 3: service}}
	var activation ipc.Message
	var sent []route.Target
	h.sendRoute = func(target route.Target) { sent = append(sent, target) }
	if err := h.activate(1, route.Limits{}, &activation); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{3, 4} {
		if h.activate(id, route.Limits{}, &activation) == nil {
			t.Fatalf("accepted non-app handle %d", id)
		}
	}
	if h.activate(2, route.Limits{MaxRequestBytes: -1}, &activation) == nil || len(sent) != 1 || first.retiring {
		t.Fatal("invalid activation disturbed the current app")
	}
	limits := route.Limits{MaxRequestBytes: 1234, RequestTimeout: time.Minute}
	if err := h.activate(2, limits, &activation); err != nil {
		t.Fatal(err)
	}
	if !first.retiring || retirement != 30*time.Second || len(sent) != 2 || sent[1] != (route.Target{Port: next.Port, Limits: limits}) {
		t.Fatalf("bad switch: %+v", sent)
	}
	if h.activate(1, limits, &activation) == nil {
		t.Fatal("reactivated a retiring app")
	}

	// A replacement manager sees the active handle, never the retiring one.
	var request, response bytes.Buffer
	if err := (&ipc.Writer{Out: &request}).Send(ipc.Request{Op: ipc.OpBoot, ID: ipc.Version}); err != nil {
		t.Fatal(err)
	}
	if err := h.session(bufio.NewReader(&request), &ipc.Writer{Out: &response}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	var reply ipc.Message
	if err := ipc.Read(bufio.NewReader(&response), &reply); err != nil || reply.Boot == nil || reply.Boot.Active != 2 || len(reply.Boot.Processes) != 2 {
		t.Fatalf("boot: %+v, %v", reply.Boot, err)
	}
	trial := h.trial
	if trial.release != "v2" || trial.deadline <= ipc.Uptime() || activation.Failures != 0 {
		t.Fatalf("wrong trial: %+v", trial)
	}
	for _, p := range reply.Boot.Processes {
		if p.ID == first.ID {
			t.Fatal("retiring app offered for adoption")
		}
	}
	if err := h.activate(2, limits, &activation); err != nil || next.retiring {
		t.Fatal("adopting the active app retired it")
	}
	h.exited(first)
	if h.active != 2 || h.target.Port != next.Port || h.trial != trial {
		t.Fatal("old exit changed active route")
	}
	if h.exited(next) != 1 || h.active != 0 || sent[len(sent)-1] != (route.Target{}) {
		t.Fatal("active app exit did not clear the route")
	}
}

func TestExitDuringSelection(t *testing.T) {
	old := &workload{Process: ipc.Process{ID: 1, Release: "old", Port: 32001}, done: make(chan struct{})}
	next := &workload{Process: ipc.Process{ID: 2, Release: "new", Port: 32002}, done: make(chan struct{}), rollbackWindow: time.Minute}
	h := supervisor{children: map[uint64]*workload{1: old, 2: next}, active: 1}
	h.exited(next)
	var reply ipc.Message
	if err := h.activate(next.ID, route.Limits{}, &reply); err != nil || reply.Failures != 1 || h.active != old.ID || old.retiring {
		t.Fatalf("lost route or missed failed candidate: %+v, %v", reply, err)
	}
	if h.activate(next.ID, route.Limits{}, &reply) == nil {
		t.Fatal("reused a dead candidate")
	}
}

// The manager saved the selection, then died before asking init to route it.
func TestTrialOnAdoption(t *testing.T) {
	c := &workload{Process: ipc.Process{ID: 2, Port: 32002, Release: "new"}, done: make(chan struct{}), rollbackWindow: time.Minute}
	h := supervisor{children: map[uint64]*workload{2: c}}
	var reply ipc.Message
	if err := h.handle(ipc.Request{Op: ipc.OpActivate, ID: 2}, nil, &reply); err != nil || h.exited(c) != 1 {
		t.Fatalf("adopted candidate did not start a trial: %v", err)
	}
	for _, want := range []int{2, 3} {
		if err := h.handle(ipc.Request{Op: ipc.OpStartFailed, Release: "new"}, nil, &reply); err != nil || reply.Failures != want {
			t.Fatalf("restart failure: %+v, %v", reply, err)
		}
	}
	h.trial.deadline = -1
	if h.trial.failed("new") != 3 || h.trial.failed("other") != 0 {
		t.Fatal("late or unrelated failure changed the trial")
	}
	c.ID, c.done = 3, make(chan struct{})
	h.children[3] = c
	if err := h.handle(ipc.Request{Op: ipc.OpActivate, ID: 3}, nil, &reply); err != nil || reply.Failures != 3 || h.trial.deadline != -1 {
		t.Fatalf("pending rollback lost on restart: %+v, %v", reply, err)
	}
}

func TestProxySnapshotAndBackpressure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	h := supervisor{ctx: ctx, target: route.Target{Port: 31000}}
	// A stalled proxy must be killed without blocking init or losing state.
	done := make(chan error, 1)
	stalled := exec.Command("cat")
	stdin, err := stalled.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	go func() { done <- h.runProxy(stalled) }()
	for {
		h.mu.Lock()
		ready := h.sendRoute != nil
		if ready {
			for i := 0; i < 100000 && h.sendRoute != nil; i++ {
				h.setRoute(1, route.Target{Port: 32000 + i%1000})
			}
		}
		h.mu.Unlock()
		if ready {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("proxy exited before receiving a route: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	if err := <-done; err == nil || ctx.Err() != nil {
		t.Fatalf("stalled proxy was not restarted promptly: %v", err)
	}
	var out bytes.Buffer
	cmd := exec.Command("sh", "-c", "read -r line <&3 && echo \"$line\"")
	cmd.Stdout = &out
	if err := h.runProxy(cmd); err != nil {
		t.Fatal(err)
	}
	var target route.Target
	if err := json.Unmarshal(out.Bytes(), &target); err != nil || target != h.target || target.Port == 31000 {
		t.Fatalf("new proxy got %v, want %v: %v", target, h.target, err)
	}
}

func TestOutputWaitsForHandleWithoutLockingSupervisor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var data bytes.Buffer
		h := &supervisor{reports: &ipc.Writer{Out: &data}}
		ready := make(chan struct{})
		w := reportOutput{h, 1, ready}
		go w.Write([]byte("first"))
		synctest.Wait()
		if data.Len() != 0 || !h.mu.TryLock() {
			t.Fatal("output preceded the handle or blocked supervision")
		}
		h.mu.Unlock()
		close(ready)
		synctest.Wait()
		if data.Len() == 0 {
			t.Fatal("lost initial output")
		}
	})
}
