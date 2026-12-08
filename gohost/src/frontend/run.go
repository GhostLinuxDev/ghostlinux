package frontend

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

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
)

const (
	// shutdownWait is how long the frontend gives its requests to finish
	// when it is stopped.
	shutdownWait = 4 * time.Second
	// handshakeInterval is how often the frontend tells GoHost about the
	// handshakes that failed, when more have.
	handshakeInterval = 5 * time.Second
)

// Run serves port 443, on https, and port 80, from plain when the config
// GoHost sends says there is one, until ctx is done or GoHost goes. It reads
// GoHost's messages from in and writes its own to out.
func Run(ctx context.Context, in io.Reader, out io.Writer, https net.Listener, plain func() (net.Listener, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := newPipe(in, out)
	first, err := p.receive()
	if err != nil {
		return err
	}
	if first.Op != opConfig || first.Config == nil {
		return fmt.Errorf("GoHost sent %q before the config", first.Op)
	}
	config := *first.Config

	events.Forward(func(event events.Event) {
		err := p.send(message{Op: opEvent, Event: &event})
		if err != nil {
			log.Printf("GoHost HTTPS: pass on event %s: %v", event.Event, err)
		}
	})
	c := newClient(p)
	routes := newRouter(config.Ingress, func(address string) {
		err := p.send(message{Op: opDrained, Address: address})
		if err != nil {
			log.Printf("GoHost HTTPS: say %s has drained: %v", address, err)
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
		log.Print("GoHost HTTPS: serving ingress over mTLS on port 443")
	} else {
		https = server.LimitConnections(https, server.MaxConnections, server.MaxConnectionsPerAddress)
		log.Printf("GoHost HTTPS: serving %s on port 443", config.Host)
		if len(config.Redirects) != 0 {
			log.Printf("GoHost HTTPS: redirecting %s to %s", strings.Join(config.Redirects, ", "), config.Host)
		}
	}

	// GoHost's messages. When it goes, so does the frontend.
	go func() {
		defer cancel()
		defer c.close()
		for {
			m, err := p.receive()
			if err != nil {
				if !errors.Is(err, errClosed) {
					log.Printf("GoHost HTTPS: %v", err)
				}
				return
			}
			switch m.Op {
			case opRoute:
				routes.route(m.Address)
			case opCertificate, opSignature:
				c.answer(m)
			default:
				log.Printf("GoHost HTTPS: GoHost sent an unknown message %q", m.Op)
			}
		}
	}()
	go reportHandshakes(ctx, p)

	servers := []*http.Server{public}
	failed := make(chan error, 2)
	if config.Plain {
		listener, err := plain()
		if err != nil {
			log.Printf("GoHost HTTP: no redirect to HTTPS: %v", err)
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
// frontend started, whenever more have.
func reportHandshakes(ctx context.Context, p *pipe) {
	ticker := time.NewTicker(handshakeInterval)
	defer ticker.Stop()
	var reported uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		failed := server.FailedHandshakes()
		var total uint64
		for _, port := range failed {
			total += port.Failed
		}
		if total == reported {
			continue
		}
		err := p.send(message{Op: opHandshakes, Handshakes: failed})
		if err != nil {
			log.Printf("GoHost HTTPS: report failed handshakes: %v", err)
			continue
		}
		reported = total
	}
}
