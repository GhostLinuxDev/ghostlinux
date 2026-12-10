//go:build linux

// The proxy serves a node's ports 443 and 80 for GoHost, PID 1, which starts
// it as a user of its own in a root that holds only this binary. It finds
// the ports and its pipes to GoHost where package contact says, and holds
// no private key.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/proxy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
)

func main() {
	err := run()
	if err != nil {
		log.Fatalf("Proxy: stopped: %v", err)
	}
}

func run() error {
	err := reportConfinement()
	if err != nil {
		return err
	}
	commands := os.NewFile(contact.Commands, "commands")
	reports := os.NewFile(contact.Reports, "reports")
	if commands == nil || reports == nil {
		return fmt.Errorf("no pipes to GoHost at file descriptors %d and %d", contact.Commands, contact.Reports)
	}
	https, err := fileListener(contact.HTTPS, "https")
	if err != nil {
		return fmt.Errorf("port 443: %w", err)
	}
	plain := func() (net.Listener, error) {
		return fileListener(contact.PlainHTTP, "http")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return proxy.Run(ctx, commands, reports, https, plain)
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

// reportConfinement logs the user, groups and root the proxy runs with, for
// make check-deploy-extended to compare with what GoHost should have given
// it, and refuses to run as root.
func reportConfinement() error {
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 || os.Geteuid() == 0 || gid == 0 || os.Getegid() == 0 {
		return errors.New("refusing to serve as root")
	}
	groups, err := os.Getgroups()
	if err != nil {
		return fmt.Errorf("read groups: %w", err)
	}
	entries, err := os.ReadDir("/")
	if err != nil {
		return fmt.Errorf("read the root: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	const prGetNoNewPrivs = 39
	noNewPrivs, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0)
	if errno != 0 {
		return fmt.Errorf("read no_new_privs: %w", errno)
	}
	log.Printf("Proxy: running as UID %d, GID %d, groups %v, no_new_privs %d, in a root of %v", uid, gid, groups, noNewPrivs, names)
	return nil
}
