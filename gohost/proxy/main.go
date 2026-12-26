//go:build linux

// The proxy owns public TLS and reads the active application route.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/proxy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/confinement"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func main() {
	err := run()
	if err != nil {
		log.Fatalf("Proxy: stopped: %v", err)
	}
}

func run() error {
	err := confinement.Check("Proxy", 65533)
	if err != nil {
		return err
	}
	var config route.Config
	if err := json.Unmarshal([]byte(os.Getenv("GOHOST_PROXY_CONFIG")), &config); err != nil {
		return fmt.Errorf("read proxy settings: %w", err)
	}
	https, err := fileListener(4, "https")
	if err != nil {
		return fmt.Errorf("port 443: %w", err)
	}
	plain := func() (net.Listener, error) {
		return fileListener(5, "http")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	routes := os.NewFile(3, "routes")
	defer routes.Close()
	return proxy.Run(ctx, config, https, plain, routes)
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
