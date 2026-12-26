//go:build linux

// Package app is GoHost itself: it boots the node as PID 1, supervises the manager,
// proxy and workloads, and owns the boot disk.
package app

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/network"
	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/sandbox"
)

const (
	restartDelay = 2 * time.Second
	shutdownWait = 5 * time.Second
)

// Run boots the node and runs it until it powers off. GoHost also starts
// itself with arguments, to confine a release before running it.
func Run() {
	if err := sandbox.ExecChild(os.Args); err != nil {
		log.Fatal(err)
	}
	if os.Getpid() != 1 {
		log.Fatal("invalid child command")
	}
	output := bootConsole()
	raiseFileLimit()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	watchPowerButton(stop)

	runApp(ctx, stop, output)
	if restarting.Load() {
		halt("restarting", syscall.LINUX_REBOOT_CMD_RESTART)
	}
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
	log.SetOutput(output)
	fmt.Fprintf(output, "GoHost booted (PID %d)\n", os.Getpid())
	return output
}

// runApp runs a node from its boot disk. An image booted with no disk, as
// make check and make check-dhcp boot one, runs the app built into it instead.
func runApp(ctx context.Context, stop context.CancelFunc, output io.Writer) {
	err := network.BringUpLoopback()
	if err != nil {
		log.Printf("GoHost network: %v", err)
	}
	disk, err := bootdisk.Find()
	if err != nil {
		log.Printf("GoHost init: release setup failed: %v", err)
		<-ctx.Done()
		return
	}
	if disk != "" {
		runNode(ctx, stop, output, disk)
		return
	}
	network.SetAppIPv4()
	supervise(ctx, output)
}

// halt stops the node for good: it leaves the boot disk clean, then powers
// off or restarts as command says. what names that for the console.
func halt(what string, command int) {
	log.Printf("GoHost init: %s", what)

	bootdisk.Close()
	syscall.Sync()
	err := syscall.Reboot(command)
	if err != nil {
		log.Printf("GoHost init: %s failed: %v", what, err)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// supervise runs the app built into the image.
func supervise(ctx context.Context, output io.Writer) {
	for ctx.Err() == nil {
		app := exec.Command("/app/app")
		app.Dir = "/app"
		app.Env = Environment("")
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
			done := make(chan error, 1)
			go func() { done <- app.Wait() }()
			select {
			case err = <-done:
			case <-ctx.Done():
				stopChild("app", app, done, shutdownWait)
				return
			}
		}
		if err != nil {
			log.Printf("GoHost app failed: %v. Restarting in %s.", err, restartDelay)
		} else {
			log.Printf("GoHost app exited. Restarting in %s.", restartDelay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(restartDelay):
		}
	}
}

// stopChild requests a graceful exit, then kills and reaps an unresponsive
// child. The caller owns the wait channel or listens for its closure.
func stopChild[T any](name string, cmd *exec.Cmd, done <-chan T, wait time.Duration) T {
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		log.Printf("GoHost %s: signal: %v", name, err)
	}
	select {
	case result := <-done:
		return result
	case <-time.After(wait):
		log.Printf("GoHost %s: did not stop in time, sending SIGKILL", name)
		_ = cmd.Process.Kill()
		return <-done
	}
}
