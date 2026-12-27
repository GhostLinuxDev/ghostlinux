// Package proxy serves the public listeners inherited from PID 1.
package proxy

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/certs"
	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

const shutdownWait = 4 * time.Second

func Run(ctx context.Context, config route.Config, https net.Listener, plain func() (net.Listener, error), updates io.Reader) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	certificate := certs.Certificates(config.Host, config.Redirects)
	go certs.Watch(ctx, certificate, append([]string{config.Host}, config.Redirects...))
	routes := new(router)
	input := route.NewReader(updates)
	// Receive init's snapshot before accepting requests on a restarted proxy.
	if err := routes.read(input); err != nil {
		return err
	}
	public, err := server.Setup(config.Host, config.Redirects, certificate, routes.lookup)
	if err != nil {
		return err
	}
	https = server.LimitConnections(https, server.MaxConnections, server.MaxConnectionsPerAddress)
	log.Printf("Proxy HTTPS: serving %s on port 443", config.Host)
	if len(config.Redirects) != 0 {
		log.Printf("Proxy HTTPS: redirecting %s to %s", strings.Join(config.Redirects, ", "), config.Host)
	}

	servers := []*http.Server{public}
	failed := make(chan error, 3)
	go func() {
		for {
			if err := routes.read(input); err != nil {
				failed <- err
				return
			}
		}
	}()
	if config.Plain {
		listener, err := plain()
		if err != nil {
			log.Printf("Proxy HTTP: no redirect to HTTPS: %v", err)
		} else {
			var local http.Handler
			if config.Local {
				local = http.HandlerFunc(routes.serveLocal)
			}
			redirect := server.SetupRedirect(config.Host, config.Redirects, local)
			servers = append(servers, redirect)
			go func() {
				failed <- redirect.Serve(listener)
			}()
		}
	}
	go func() {
		failed <- public.ServeTLS(https, "", "")
	}()

	select {
	case <-ctx.Done():
		err = nil
	case err = <-failed:
	}
	drain, stop := context.WithTimeout(context.Background(), shutdownWait)
	defer stop()
	for _, s := range servers {
		if s.Shutdown(drain) != nil {
			s.Close()
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
