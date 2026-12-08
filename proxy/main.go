//go:build linux

// The proxy serves a node's ports 443 and 80 for GoHost, PID 1, which starts
// it as a user of its own in a root that holds only this binary. It finds
// the ports and its pipes to GoHost where package contact says, and holds
// no private key.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/proxy/src/proxy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
)

func main() {
	err := run()
	if err != nil {
		log.Fatalf("Proxy: stopped: %v", err)
	}
}

func run() error {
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
