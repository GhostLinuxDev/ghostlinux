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
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/proxyhost"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/uids"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
)

// The proxy is the binary at /proxy, which GoHost starts as itself with
// proxyArg, to confine it first.
const (
	proxyArg    = "--release-proxy"
	proxyBinary = "/proxy"
)

const (
	// proxyRestartDelay is the first wait before a proxy that exited is
	// started again. It doubles while the proxy keeps exiting, up to
	// proxyMaxDelay. The ports stay open meanwhile, so clients wait in the
	// queue rather than being refused.
	proxyRestartDelay = 100 * time.Millisecond
	proxyMaxDelay     = 5 * time.Second
	// proxySettled is how long a proxy must run for the next restart to
	// wait only proxyRestartDelay again.
	proxySettled = time.Minute
)

// runningProxy is the node's proxy, once it has settings.
var runningProxy atomic.Pointer[proxyhost.Supervisor]

// failedHandshakes returns the handshakes that failed on each of the node's
// ports, for its status: the deploy API's, which GoHost serves, and the
// proxy's.
func failedHandshakes() any {
	failed := handshakes.Failed()
	running := runningProxy.Load()
	if running != nil {
		maps.Copy(failed, running.Handshakes())
	}
	return failed
}

// startProxy opens port 443 and, on a node that faces the public, port
// 80, and runs the proxy that serves them until ctx is done. The
// proxy gets certificates from certificate, whose keys stay here.
func startProxy(ctx context.Context, config contact.Config, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*proxyhost.Supervisor, error) {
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
	supervisor := proxyhost.NewSupervisor(config, certificate)
	runningProxy.Store(supervisor)
	go superviseProxy(ctx, supervisor, https, plain)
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

// superviseProxy runs the proxy, and starts it again whenever it
// exits, until ctx is done.
func superviseProxy(ctx context.Context, supervisor *proxyhost.Supervisor, https, plain *os.File) {
	defer https.Close()
	if plain != nil {
		defer plain.Close()
	}
	delay := proxyRestartDelay
	for ctx.Err() == nil {
		started := time.Now()
		err := runProxy(ctx, supervisor, https, plain)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > proxySettled {
			delay = proxyRestartDelay
		}
		log.Printf("GoHost proxy: the proxy exited: %v. Restarting in %s.", err, delay)
		events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.proxy_exited",
			Message: "The proxy exited", Attributes: events.ErrorAttributes(err)})
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, proxyMaxDelay)
	}
}

// runProxy starts one proxy process and talks to it until it exits,
// ctx is done or it breaks the protocol, and returns why it ended.
func runProxy(ctx context.Context, supervisor *proxyhost.Supervisor, https, plain *os.File) error {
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

	cmd := exec.Command("/init", proxyArg)
	cmd.ExtraFiles = []*os.File{commandsIn, reportsOut, https}
	if plain != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, plain)
	}
	// The file descriptors are in the order package contact names them:
	// Commands, Reports, HTTPS and PlainHTTP. Nothing of GoHost's
	// environment goes but whether to log more.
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
		// The proxy went, or broke the protocol and must go.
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

// execProxy runs as GoHost started with proxyArg, in a mount namespace of
// its own. It builds a root that holds only the proxy, read-only, enters it
// as the proxy's user and replaces itself with the proxy, which finds its
// pipes and ports where package contact says.
func execProxy() error {
	err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, "")
	if err != nil {
		return fmt.Errorf("make the proxy's mount namespace private: %w", err)
	}
	err = enterProxyRoot()
	if err != nil {
		return err
	}
	err = becomeUser(uids.Proxy)
	if err != nil {
		return err
	}
	err = checkReleaseRoot(false)
	if err != nil {
		return err
	}
	return execConfined(proxyBinary)
}
