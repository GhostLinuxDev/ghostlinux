//go:build linux

package app

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func listenFile(address string) (*os.File, error) {
	l, err := net.Listen("tcp4", address)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	return l.(*net.TCPListener).File()
}

func (h *supervisor) startProxy(config route.Config) error {
	https, err := listenFile(":443")
	if err != nil {
		return err
	}
	files := []*os.File{https}
	addr := plainAddress(config.Plain, config.Local)
	config.Plain = false
	if addr != "" {
		plain, err := listenFile(addr)
		if err != nil {
			log.Printf("GoHost HTTP: %v", err)
		} else {
			files = append(files, plain)
			config.Plain = true
		}
	}
	data, err := json.Marshal(config)
	if err != nil {
		for _, f := range files {
			f.Close()
		}
		return err
	}
	h.web = true
	h.proxy.Add(1)
	go func() {
		defer h.proxy.Done()
		defer func() {
			for _, f := range files {
				f.Close()
			}
		}()
		delay := 100 * time.Millisecond
		for h.ctx.Err() == nil {
			started := time.Now()
			cmd := sandbox.Proxy()
			cmd.ExtraFiles = files
			cmd.Env = []string{"GOHOST_PROXY_CONFIG=" + string(data)}
			cmd.Stdout, cmd.Stderr = h.console, h.console
			if os.Getenv("GOHOST_APP_DEBUG") == "1" {
				cmd.Env = append(cmd.Env, "GOHOST_APP_DEBUG=1")
			}
			err := h.runProxy(cmd)
			if h.ctx.Err() != nil {
				return
			}
			if time.Since(started) > time.Minute {
				delay = 100 * time.Millisecond
			}
			log.Printf("GoHost proxy: %v; restarting in %s", err, delay)
			select {
			case <-h.ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(delay*2, 5*time.Second)
		}
	}()
	return nil
}

// Each proxy inherits a fresh read end at fd 3, followed by the listeners.
// Writes below PIPE_BUF are atomic. A stalled reader cannot block PID 1.
func (h *supervisor) runProxy(cmd *exec.Cmd) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer writer.Close()
	fd := int(writer.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		reader.Close()
		return err
	}
	cmd.ExtraFiles = append([]*os.File{reader}, cmd.ExtraFiles...)
	cmd.WaitDelay = time.Second
	err = startChild(cmd)
	reader.Close()
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.sendRoute = func(target route.Target) {
		data, err := target.Frame()
		if err == nil {
			var n int
			n, err = syscall.Write(fd, data)
			if err == nil && n != len(data) {
				err = io.ErrShortWrite
			}
		}
		if err != nil {
			// Restart with the latest snapshot instead of dropping an update.
			h.sendRoute = nil
			_ = cmd.Process.Kill()
		}
	}
	h.sendRoute(h.target)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.sendRoute = nil
		h.mu.Unlock()
	}()
	done := make(chan error, 1)
	go func() { done <- waitChild(cmd) }()
	select {
	case err := <-done:
		return err
	case <-h.ctx.Done():
		return stopChild(cmd.Path, cmd, done, shutdownWait)
	}
}
