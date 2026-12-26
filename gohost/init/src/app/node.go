//go:build linux

package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

var started = ipc.Uptime()

type supervisor struct {
	ctx       context.Context
	stop      context.CancelFunc
	console   io.Writer
	boot      ipc.Boot
	security  authority
	web       bool
	proxy     sync.WaitGroup
	users     uids.Services
	next      uint64
	mu        sync.Mutex
	reports   *ipc.Writer
	children  map[uint64]*workload
	active    uint64
	target    route.Target
	sendRoute func(route.Target)
}

func runNode(ctx context.Context, stop context.CancelFunc, console io.Writer, disk string) {
	h := &supervisor{ctx: ctx, stop: stop, console: console, children: make(map[uint64]*workload)}
	if err := h.prepare(disk); err != nil {
		log.Printf("GoHost init: %v", err)
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		err := h.manager()
		if ctx.Err() != nil {
			break
		}
		log.Printf("GoHost manager exited: %v; restarting", err)
		select {
		case <-ctx.Done():
		case <-time.After(restartDelay):
		}
	}
	h.shutdown()
	h.proxy.Wait()
}

func (h *supervisor) prepare(disk string) error {
	if err := bootdisk.Mount(disk); err != nil {
		return err
	}
	h.boot.Started, h.boot.Mounted = started, ipc.Uptime()
	if err := prepareSystem(); err != nil {
		return err
	}
	go reapOrphans(h.ctx)
	if err := bootdisk.Prepare(); err != nil {
		return err
	}
	network.SetAppIPv4()
	b := &h.boot
	b.Protocol, b.Tried = ipc.Version, triedRelease()
	var err error
	b.GoHost, err = storage.HashFile("/init")
	if err != nil {
		return err
	}
	b.Kernel, b.Initramfs, err = bootfiles.Booted(bootdisk.Root, b.Tried)
	if err != nil {
		log.Printf("GoHost init: boot files: %v", err)
	}
	diskFiles := bootfiles.Store{Root: bootdisk.Root}
	if err := diskFiles.Cleanup(); err != nil {
		log.Print(err)
	}
	if err := diskFiles.InstallBootLoader("/grub"); err != nil {
		log.Print(err)
	}
	return h.security.open(*b)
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
		return h.activate(q.ID, q.Limits)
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
