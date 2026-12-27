//go:build linux

package app

import (
	"bufio"
	"errors"
	"io"
	"log"
	"os"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

func (h *supervisor) manager() error {
	in, requests, err := os.Pipe()
	if err != nil {
		return err
	}
	defer in.Close()
	defer requests.Close()
	responses, out, err := os.Pipe()
	if err != nil {
		return err
	}
	defer out.Close()
	defer responses.Close()
	cmd := sandbox.Manager()
	cmd.ExtraFiles = []*os.File{requests, responses}
	cmd.Stdout, cmd.Stderr = h.console, h.console
	cmd.WaitDelay = time.Second
	if err = startChild(cmd); err != nil {
		return err
	}
	requests.Close()
	responses.Close()
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		done <- waitChild(cmd)
		close(exited)
		in.Close()
	}()
	go func() {
		select {
		case <-h.ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-exited:
			case <-time.After(12 * time.Second):
				_ = cmd.Process.Kill()
			}
		case <-exited:
			return
		}
	}()
	writer := &ipc.Writer{Out: out}
	err = h.session(bufio.NewReader(in), writer)
	h.mu.Lock()
	h.reports = nil
	h.mu.Unlock()
	out.Close()
	select {
	case exit := <-done:
		return errors.Join(err, exit)
	case <-time.After(time.Second):
		_ = cmd.Process.Kill()
		return errors.Join(err, <-done)
	}
}

func (h *supervisor) session(in *bufio.Reader, out *ipc.Writer) error {
	var hello ipc.Request
	if err := ipc.Read(in, &hello); err != nil {
		return err
	}
	if hello.Op != ipc.OpBoot || hello.ID != ipc.Version {
		return errors.New("invalid manager hello")
	}
	h.mu.Lock()
	h.reports = out
	boot := h.boot
	boot.Active = h.active
	for _, c := range h.children {
		if !c.retiring {
			boot.Processes = append(boot.Processes, c.Process)
		}
	}
	err := out.Send(ipc.Message{Boot: &boot})
	h.mu.Unlock()
	if err != nil {
		return err
	}
	for {
		var q ipc.Request
		if err := ipc.Read(in, &q); err != nil {
			return err
		}
		var m ipc.Message
		if q.Op == ipc.OpStart {
			if err := h.start(q, out); err != nil {
				m.Error = err.Error()
			} else {
				continue
			}
		} else {
			if q.Op == ipc.OpInstall && h.boot.Tried {
				// Close this session, including any unconsumed image bytes.
				return errors.New("cannot replace an unconfirmed boot")
			}
			if err := h.handle(q, in, &m); err != nil {
				// A malformed binary tail has no safe next frame.
				if errors.Is(err, ipc.ErrImageFrame) {
					return err
				}
				m.Error = err.Error()
			}
		}
		if err := out.Send(m); err != nil {
			return err
		}
	}
}

func (h *supervisor) handle(q ipc.Request, in io.Reader, m *ipc.Message) error {
	switch q.Op {
	case ipc.OpConfigure:
		if h.web {
			return nil
		}
		if q.Debug {
			os.Setenv("GOHOST_APP_DEBUG", "1")
			quietKernelConsole()
			bootdisk.LogVolumes()
		}
		if q.Name != "" {
			if err := syscall.Sethostname([]byte(q.Name)); err != nil {
				log.Print(err)
			}
		}
		network.ConfigurePrivate(q.Private)
		if q.Version != "" {
			os.Setenv("GOHOST_RELEASE", q.Version)
		}
		return h.startProxy(q.Web)
	case ipc.OpActivate:
		return h.activate(q.ID, q.Limits, m)
	case ipc.OpStartFailed:
		h.mu.Lock()
		if h.active == 0 {
			m.Failures = h.trial.failed(q.Release)
		}
		h.mu.Unlock()
	case ipc.OpStop:
		h.stopWorkload(q.ID)
	case ipc.OpSpace:
		var ok bool
		m.Size, m.Free, ok = bootdisk.VolumeSpace(q.Volume)
		if !ok {
			return errors.New("volume not mounted")
		}
	case ipc.OpRestart:
		restarting.Store(true)
		h.stop()
	case ipc.OpConfirm:
		if !h.boot.Tried {
			return errors.New("no trial boot")
		}
		if err := h.security.confirm(); err != nil {
			return err
		}
		h.boot.Tried = false
	default:
		return h.security.handle(q, in, m)
	}
	return nil
}
