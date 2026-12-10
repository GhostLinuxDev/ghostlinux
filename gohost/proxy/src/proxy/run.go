// Package proxy serves a node's ports 443 and 80, which GoHost opened and
// passed it, and proxies requests to the app GoHost names. It holds no
// private key: GoHost signs each handshake. It talks to GoHost only through
// package contact.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
)

const (
	// shutdownWait is how long the proxy gives its requests to finish
	// when it is stopped.
	shutdownWait = 4 * time.Second
	// handshakeInterval is how often the proxy tells GoHost about the
	// handshakes that failed, when more have.
	handshakeInterval = 5 * time.Second
)

// Run serves port 443, on https, and port 80, from plain when the config
// GoHost sends says there is one, until ctx is done or GoHost goes. It reads
// GoHost's messages from in and writes its own to out.
func Run(ctx context.Context, in io.Reader, out io.Writer, https net.Listener, plain func() (net.Listener, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := contact.NewPipe(in, out)
	first, err := p.Receive()
	if err != nil {
		return err
	}
	if first.Op != contact.OpConfig || first.Config == nil {
		return fmt.Errorf("GoHost sent %q before the config", first.Op)
	}
	config := *first.Config
	if config.Version != contact.Version {
		return fmt.Errorf("GoHost speaks version %d of the contact, and this proxy version %d", config.Version, contact.Version)
	}

	server.SetEvents(func(event contact.Event) {
		err := p.Send(contact.Message{Op: contact.OpEvent, Event: &event})
		if err != nil {
			log.Printf("Proxy HTTPS: pass on event %s: %v", event.Event, err)
		}
	})
	c := newClient(p)
	routes := newRouter(config.Ingress, func(address string) {
		err := p.Send(contact.Message{Op: contact.OpDrained, Address: address})
		if err != nil {
			log.Printf("Proxy HTTPS: say %s has drained: %v", address, err)
		}
	})

	var public *http.Server
	if config.Ingress {
		public, err = server.SetupMutual(c.GetCertificate, []byte(config.IngressCA), routes)
	} else {
		public, err = server.Setup(config.Host, config.Redirects, c.GetCertificate, routes)
	}
	if err != nil {
		return err
	}
	if config.Ingress {
		// Every connection comes from a few ingress nodes, so only the total
		// is limited.
		https = server.LimitConnections(https, server.MaxConnections, 0)
		log.Print("Proxy HTTPS: serving ingress over mTLS on port 443")
	} else {
		https = server.LimitConnections(https, server.MaxConnections, server.MaxConnectionsPerAddress)
		log.Printf("Proxy HTTPS: serving %s on port 443", config.Host)
		if len(config.Redirects) != 0 {
			log.Printf("Proxy HTTPS: redirecting %s to %s", strings.Join(config.Redirects, ", "), config.Host)
		}
	}

	// GoHost's messages. When it goes, so does the proxy.
	go func() {
		defer cancel()
		defer c.close()
		for {
			m, err := p.Receive()
			if err != nil {
				if !errors.Is(err, contact.ErrClosed) {
					log.Printf("Proxy HTTPS: %v", err)
				}
				return
			}
			switch m.Op {
			case contact.OpRoute:
				routes.route(m.Address)
			case contact.OpCertificate, contact.OpSignature:
				c.answer(m)
			default:
				log.Printf("Proxy HTTPS: GoHost sent an unknown message %q", m.Op)
			}
		}
	}()
	go reportHandshakes(ctx, p)

	servers := []*http.Server{public}
	failed := make(chan error, 2)
	if config.Plain {
		listener, err := plain()
		if err != nil {
			log.Printf("Proxy HTTP: no redirect to HTTPS: %v", err)
		} else {
			var local http.Handler
			if config.Local {
				local = routes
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

// reportHandshakes tells GoHost about the handshakes that failed since the
// proxy started, whenever more have.
func reportHandshakes(ctx context.Context, p *contact.Pipe) {
	ticker := time.NewTicker(handshakeInterval)
	defer ticker.Stop()
	var reported uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		failed := handshakes.Failed()
		var total uint64
		for _, port := range failed {
			total += port.Failed
		}
		if total == reported {
			continue
		}
		err := p.Send(contact.Message{Op: contact.OpHandshakes, Handshakes: failed})
		if err != nil {
			log.Printf("Proxy HTTPS: report failed handshakes: %v", err)
			continue
		}
		reported = total
	}
}
