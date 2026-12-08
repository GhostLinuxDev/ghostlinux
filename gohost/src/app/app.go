//go:build linux

// Package app is GoHost itself: it boots the node as PID 1, serves HTTPS and
// the deploy API, and runs the app and background services.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

const (
	restartDelay = 2 * time.Second
	shutdownWait = 5 * time.Second
)

// recentLogs holds GoHost's own lines for the deploy API. They include an
// app's last lines when it exits unexpectedly or is rejected.
var recentLogs = logbuffer.New(200)

// Run boots the node and runs it until it powers off. GoHost also starts
// itself with arguments, to confine a release before running it.
func Run() {
	if len(os.Args) >= 3 && len(os.Args) <= 4 && os.Args[1] == "--release-app" {
		config := ""
		if len(os.Args) == 4 {
			config = os.Args[3]
		}
		err := execVolumeApp(os.Args[2], config)
		if err != nil {
			log.Fatal(err)
		}
	}
	if len(os.Args) == 5 && os.Args[1] == "--release-service" {
		err := execServiceRelease(os.Args[2], os.Args[3], os.Args[4])
		if err != nil {
			log.Fatal(err)
		}
	}
	output := bootConsole()
	raiseFileLimit()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	watchPowerButton(stop)

	runApp(ctx, stop, output)
	if restarting.Load() {
		events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.restarting", Message: "GoHost is restarting"})
		events.Flush(2 * time.Second)
		halt("restarting", syscall.LINUX_REBOOT_CMD_RESTART)
	}
	events.Send(events.Event{Level: events.LevelInfo, Event: "gohost.stopping", Message: "GoHost is powering off"})
	events.Flush(2 * time.Second)
	halt("powering off", syscall.LINUX_REBOOT_CMD_POWER_OFF)
}

// restarting is set when the node is to restart once it has stopped, in
// place of powering off.
var restarting atomic.Bool

func bootConsole() io.Writer {
	var output io.Writer = os.Stdout
	if display, err := os.OpenFile("/dev/tty0", os.O_WRONLY|syscall.O_NOCTTY, 0); err == nil {
		output = io.MultiWriter(os.Stdout, display)
	}
	own := io.MultiWriter(recentLogs.Writer(""), output)
	log.SetOutput(own)
	fmt.Fprintf(own, "GoHost booted (PID %d)\n", os.Getpid())
	return output
}

// runApp runs a node from its boot disk. An image booted with no disk, as
// make check and make check-dhcp boot one, runs the app built into it instead.
func runApp(ctx context.Context, stop context.CancelFunc, output io.Writer) {
	err := bringUpLoopback()
	if err != nil {
		log.Printf("GoHost network: %v", err)
	}
	disk, err := bootDisk()
	if err != nil {
		log.Printf("GoHost init: release setup failed: %v", err)
		<-ctx.Done()
		return
	}
	if disk != "" {
		runNode(ctx, stop, output, disk)
		return
	}
	err = events.Setup(events.Options{Source: "gohost"})
	if err != nil {
		log.Printf("GoHost init: events: %v", err)
	}
	if ip := guestIPv4(); ip != "" {
		os.Setenv("GOHOST_APP_IPV4", ip)
	}
	appPort := ""
	// GOHOST_HTTPS on the kernel command line asks for HTTPS. Nothing sets it
	// since make run went.
	if host := os.Getenv("GOHOST_HTTPS"); host != "" {
		port, err := startHTTPS(ctx, host, stop)
		if err != nil {
			log.Printf("GoHost init: HTTPS setup failed: %v", err)
			<-ctx.Done()
			return
		}
		appPort = port
	}
	supervise(ctx, appPort, output)
}

// halt stops the node for good: it leaves the boot disk clean, then powers
// off or restarts as command says. what names that for the console.
func halt(what string, command int) {
	log.Printf("GoHost init: %s", what)
	if command == syscall.LINUX_REBOOT_CMD_RESTART {
		recordStopping()
	}
	closeReleaseStore()
	syscall.Sync()
	err := syscall.Reboot(command)
	if err != nil {
		log.Printf("GoHost init: %s failed: %v", what, err)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// startHTTPS serves public HTTPS for the app built into an image with no
// disk, and returns the loopback port the app must listen on. With nowhere
// to keep a key, it makes one for this boot.
func startHTTPS(ctx context.Context, host string, stop context.CancelFunc) (string, error) {
	if net.ParseIP(host) == nil {
		return "", errors.New("an image with no disk serves HTTPS on an IP address only")
	}
	err := prepareSystem(false)
	if err != nil {
		return "", err
	}
	node, err = identity.Temporary()
	if err != nil {
		return "", err
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return "", err
	}
	err = startFrontend(ctx, host, nil, nil, stop, server.Proxy(loopback(port), false))
	if err != nil {
		return "", err
	}
	return port, nil
}

// freeLoopbackPort picks a port for an app process to listen on. Each process
// gets its own, so a candidate can start beside the running release.
func freeLoopbackPort() (string, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), nil
}

func loopback(port string) string {
	return net.JoinHostPort("127.0.0.1", port)
}

// ingressOnly is set on an app node, where GoHost accepts requests from
// ingress over mTLS in place of public HTTPS. It is set once, from the node's
// settings, before any app starts.
var ingressOnly bool

// forwardLocal is set on a node whose log URL is http://127.0.0.1, where
// port 80 passes GoHost's own requests to the app.
var forwardLocal bool

// startFrontend serves port 443. On an app node it accepts only clients with
// a certificate signed by ingressCA. Otherwise it serves host to the public.
func startFrontend(ctx context.Context, host string, redirects []string, ingressCA []byte, stop context.CancelFunc, handler http.Handler) error {
	var proxy *http.Server
	var err error
	// The node's certificate is the one its deploy API serves. An app node
	// always serves it, and so does a public node reached by IP address.
	if ingressOnly {
		if node == nil {
			return errors.New("the node has no identity to serve")
		}
		proxy, err = server.SetupMutual(node.GetCertificate, ingressCA, handler)
	} else if node == nil {
		proxy, err = server.Setup(host, redirects, nil, handler)
	} else {
		proxy, err = server.Setup(host, redirects, node.GetCertificate, handler)
	}
	if err != nil {
		return err
	}
	public, err := net.Listen("tcp4", ":443")
	if err != nil {
		return err
	}
	if ingressOnly {
		// Every connection comes from a few ingress nodes, so only the total
		// is limited.
		public = server.LimitConnections(public, server.MaxConnections, 0)
		log.Print("GoHost HTTPS: serving ingress over mTLS on port 443")
	} else {
		public = server.LimitConnections(public, server.MaxConnections, server.MaxConnectionsPerAddress)
		log.Printf("GoHost HTTPS: serving %s on port 443", host)
		if len(redirects) != 0 {
			log.Printf("GoHost HTTPS: redirecting %s to %s", strings.Join(redirects, ", "), host)
		}
		var local http.Handler
		if forwardLocal {
			local = handler
		}
		startRedirect(ctx, host, redirects, local)
	}
	go func() {
		if err := proxy.ServeTLS(public, "", ""); err != nil && err != http.ErrServerClosed {
			log.Printf("GoHost HTTPS: %v", err)
			stop()
		}
	}()
	go func() {
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := proxy.Shutdown(drain); err != nil {
			proxy.Close()
		}
	}()
	return nil
}

// startRedirect sends plain HTTP on port 80 to HTTPS, and with local passes
// requests from this machine to local. Without it the node still serves HTTPS.
func startRedirect(ctx context.Context, host string, redirects []string, local http.Handler) {
	plain, err := net.Listen("tcp4", ":80")
	if err != nil {
		log.Printf("GoHost HTTP: no redirect to HTTPS: %v", err)
		return
	}
	redirect := server.SetupRedirect(host, redirects, local)
	go func() {
		err := redirect.Serve(plain)
		if err != nil && err != http.ErrServerClosed {
			log.Printf("GoHost HTTP: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		redirect.Close()
	}()
}

// supervise runs the app built into the image. With appPort, the app listens
// on that loopback port, which GoHost forwards requests to.
func supervise(ctx context.Context, appPort string, output io.Writer) {
	for ctx.Err() == nil {
		app := exec.Command("/app/app")
		if appPort != "" {
			app.Env = append(os.Environ(), "PORT="+appPort)
		}
		app.Dir = "/app"
		app.Stdout = os.Stdout
		app.Stderr = os.Stderr
		if os.Getenv("GOHOST_APP_DEBUG") == "1" {
			app.Stdout = output
			app.Stderr = output
		}
		app.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
		}

		log.Print("GoHost init: launching /app/app as UID 65534, GID 65534")
		err := app.Start()
		if err == nil {
			log.Printf("GoHost init: app started (PID %d)", app.Process.Pid)
			events.Send(events.Event{Level: events.LevelInfo, Event: "supervisor.app_started", Message: "App started"})
			done := make(chan error, 1)
			go func() { done <- app.Wait() }()
			select {
			case err = <-done:
			case <-ctx.Done():
				stopApp(app, done)
				return
			}
		}
		exited := events.Event{Level: events.LevelWarn, Event: "supervisor.app_exited", Message: "App exited"}
		if err != nil {
			log.Printf("GoHost app failed: %v. Restarting in %s.", err, restartDelay)
			exited.Attributes = events.ErrorAttributes(err)
		} else {
			log.Printf("GoHost app exited. Restarting in %s.", restartDelay)
		}
		events.Send(exited)
		select {
		case <-ctx.Done():
			return
		case <-time.After(restartDelay):
		}
	}
}

func stopApp(app *exec.Cmd, done <-chan error) {
	log.Print("GoHost init: stopping app with SIGTERM")
	if err := app.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		log.Printf("GoHost init: signal app: %v", err)
	}
	select {
	case <-done:
		log.Print("GoHost init: app stopped")
	case <-time.After(shutdownWait):
		log.Print("GoHost init: app did not stop in time, sending SIGKILL")
		_ = app.Process.Kill()
		<-done
	}
}
