//go:build linux

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/frontend"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
)

// The frontend is GoHost started again with frontendArg. It finds its pipes
// and listeners at these file descriptors.
const (
	frontendArg       = "--frontend"
	frontendCommands  = 3
	frontendReports   = 4
	frontendHTTPS     = 5
	frontendPlainHTTP = 6
)

const (
	// frontendRestartDelay is the first wait before a frontend that exited
	// is started again. It doubles while the frontend keeps exiting, up to
	// frontendMaxDelay. The ports stay open meanwhile, so clients wait in
	// the queue rather than being refused.
	frontendRestartDelay = 100 * time.Millisecond
	frontendMaxDelay     = 5 * time.Second
	// frontendSettled is how long a frontend must run for the next restart
	// to wait only frontendRestartDelay again.
	frontendSettled = time.Minute
)

// runningFrontend is the node's frontend, once it has settings.
var runningFrontend atomic.Pointer[frontend.Supervisor]

// failedHandshakes returns the handshakes that failed on each of the node's
// ports, for its status: the deploy API's, which GoHost serves, and the
// frontend's.
func failedHandshakes() any {
	failed := server.FailedHandshakes()
	running := runningFrontend.Load()
	if running != nil {
		maps.Copy(failed, running.Handshakes())
	}
	return failed
}

// startFrontend opens port 443 and, on a node that faces the public, port
// 80, and runs the frontend that serves them until ctx is done. The
// frontend gets certificates from certificate, whose keys stay here.
func startFrontend(ctx context.Context, config frontend.Config, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*frontend.Supervisor, error) {
	if certificate == nil {
		return nil, errors.New("the node has no certificate to serve")
	}
	if config.Ingress && !x509.NewCertPool().AppendCertsFromPEM([]byte(config.IngressCA)) {
		return nil, errors.New("invalid ingress CA")
	}
	https, err := listenFile(":443")
	if err != nil {
		return nil, err
	}
	var plain *os.File
	if !config.Ingress {
		plain, err = listenFile(":80")
		if err != nil {
			log.Printf("GoHost HTTP: no redirect to HTTPS: %v", err)
		} else {
			config.Plain = true
		}
	}
	supervisor := frontend.NewSupervisor(config, certificate)
	runningFrontend.Store(supervisor)
	go superviseFrontend(ctx, supervisor, https, plain)
	return supervisor, nil
}

// listenFile opens a TCP port and returns it as a file to pass on.
func listenFile(address string) (*os.File, error) {
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	return listener.(*net.TCPListener).File()
}

// superviseFrontend runs the frontend, and starts it again whenever it
// exits, until ctx is done.
func superviseFrontend(ctx context.Context, supervisor *frontend.Supervisor, https, plain *os.File) {
	defer https.Close()
	if plain != nil {
		defer plain.Close()
	}
	delay := frontendRestartDelay
	for ctx.Err() == nil {
		started := time.Now()
		err := runFrontend(ctx, supervisor, https, plain)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > frontendSettled {
			delay = frontendRestartDelay
		}
		log.Printf("GoHost HTTPS: the frontend exited: %v. Restarting in %s.", err, delay)
		events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.frontend_exited",
			Message: "The frontend exited", Attributes: events.ErrorAttributes(err)})
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, frontendMaxDelay)
	}
}

// runFrontend starts one frontend process and talks to it until it exits,
// ctx is done or it breaks the protocol, and returns why it ended.
func runFrontend(ctx context.Context, supervisor *frontend.Supervisor, https, plain *os.File) error {
	commandsIn, commandsOut, err := os.Pipe()
	if err != nil {
		return err
	}
	defer commandsOut.Close()
	reportsIn, reportsOut, err := os.Pipe()
	if err != nil {
		commandsIn.Close()
		return err
	}
	defer reportsIn.Close()

	cmd := exec.Command("/init", frontendArg)
	cmd.ExtraFiles = []*os.File{commandsIn, reportsOut, https}
	if plain != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, plain)
	}
	// Nothing of GoHost's environment but whether to log more.
	cmd.Env = []string{}
	if os.Getenv("GOHOST_APP_DEBUG") == "1" {
		cmd.Env = append(cmd.Env, "GOHOST_APP_DEBUG=1")
	}
	cmd.Stdout, cmd.Stderr = log.Writer(), log.Writer()
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	err = cmd.Start()
	commandsIn.Close()
	reportsOut.Close()
	if err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	session := make(chan error, 1)
	go func() { session <- supervisor.Session(ctx, reportsIn, commandsOut) }()

	select {
	case err = <-session:
		// The frontend went, or broke the protocol and must go.
		_ = cmd.Process.Kill()
		exit := <-exited
		if exit != nil {
			err = fmt.Errorf("%w (%v)", exit, err)
		}
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err = <-exited:
		case <-time.After(shutdownWait):
			_ = cmd.Process.Kill()
			err = <-exited
		}
	}
	return err
}

// serveFrontend runs as the frontend, which GoHost started with
// frontendArg in a mount namespace of its own. It confines itself, then
// serves the ports GoHost passed it.
func serveFrontend() error {
	err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, "")
	if err != nil {
		return fmt.Errorf("make the frontend's mount namespace private: %w", err)
	}
	err = enterEmptyRoot()
	if err != nil {
		return err
	}
	err = becomeUser(uids.Frontend)
	if err != nil {
		return err
	}
	err = checkReleaseRoot(false)
	if err != nil {
		return err
	}

	commands := os.NewFile(frontendCommands, "commands")
	reports := os.NewFile(frontendReports, "reports")
	https, err := fileListener(frontendHTTPS, "https")
	if err != nil {
		return fmt.Errorf("port 443: %w", err)
	}
	plain := func() (net.Listener, error) {
		return fileListener(frontendPlainHTTP, "http")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return frontend.Run(ctx, commands, reports, https, plain)
}

// fileListener returns the listener GoHost passed at file descriptor fd.
func fileListener(fd uintptr, name string) (net.Listener, error) {
	file := os.NewFile(fd, name)
	if file == nil {
		return nil, fmt.Errorf("no file descriptor %d", fd)
	}
	defer file.Close()
	return net.FileListener(file)
}
