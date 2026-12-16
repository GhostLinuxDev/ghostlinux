// Package proxyhost is GoHost's end of its conversation with the proxy, the
// process that serves ports 443 and 80. It tells the proxy where the active
// release is, answers its requests for certificates and signatures with keys
// that stay in GoHost, and sends the events it passes on.
package proxyhost

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

const (
	// maxPending bounds the certificates and signatures GoHost works on for
	// the proxy at once. Past it, a request is refused, and that
	// handshake fails.
	maxPending = 64
	// maxKeys bounds the private keys the proxy may name. A renewed
	// certificate brings a new key, and the oldest is forgotten.
	maxKeys = 16
	// maxDigest bounds what GoHost signs. An Ed25519 key signs the whole
	// message, which in a handshake is a few hundred bytes.
	maxDigest = 1024
	// maxPorts bounds the ports the proxy reports handshakes for.
	maxPorts = 4
)

// forwardedEvents are the events GoHost sends for the proxy. It sends no
// other, so a proxy that has been taken over cannot report a deploy.
var forwardedEvents = []string{"gohost.address_banned", "gohost.plain_http_refused"}

// Supervisor is GoHost's end of the conversation with the proxy. It
// outlives each proxy process, so a new one is told where the active
// release is, and the counts of failed handshakes carry on.
type Supervisor struct {
	config      contact.Config
	certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	keys        keyTable
	events      *ratelimit.Limiter

	mu sync.Mutex
	// pipe reaches the running proxy, and is nil while none runs.
	pipe    *contact.Pipe
	current string
	// limits are the limits the current release asked for.
	limits contact.Limits
	// waiting holds, for each release requests moved away from, a channel
	// closed once the proxy has finished its requests.
	waiting map[string]chan struct{}
	// earlier counts the failed handshakes of proxies that have exited,
	// and latest those of the running one.
	earlier map[string]handshakes.Count
	latest  map[string]handshakes.Count
}

// NewSupervisor returns a Supervisor for a proxy that serves config with
// the certificates certificate returns, whose keys stay in GoHost.
func NewSupervisor(config contact.Config, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *Supervisor {
	config.Version = contact.Version
	return &Supervisor{
		config:      config,
		certificate: certificate,
		keys:        keyTable{byID: map[string]crypto.Signer{}},
		events:      ratelimit.New(30, time.Minute),
		waiting:     map[string]chan struct{}{},
		earlier:     map[string]handshakes.Count{},
	}
}

// Route sends the proxy's new requests to address, under limits where that
// sets any, or answers them with 503 when address is "". A proxy started
// later is told too.
func (s *Supervisor) Route(address string, limits contact.Limits) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.current
	s.current, s.limits = address, limits
	// With no proxy running, no request is left with the previous one.
	if s.pipe != nil && previous != "" && previous != address && s.waiting[previous] == nil {
		s.waiting[previous] = make(chan struct{})
	}
	s.finish(address)
	if s.pipe == nil {
		return
	}
	err := s.pipe.Send(contact.Message{Op: contact.OpRoute, Address: address, Limits: limits})
	if err != nil {
		log.Printf("GoHost proxy: tell the proxy to route to %q: %v", address, err)
	}
}

// Drained returns a channel closed once the proxy has no request left
// with address. With no proxy running, none is.
func (s *Supervisor) Drained(address string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	waiting := s.waiting[address]
	if waiting == nil {
		waiting = make(chan struct{})
		close(waiting)
	}
	return waiting
}

// finish closes the channel waiting for address, if there is one. The
// caller holds mu.
func (s *Supervisor) finish(address string) {
	waiting := s.waiting[address]
	if waiting != nil {
		close(waiting)
		delete(s.waiting, address)
	}
}

// Handshakes returns the failed handshakes on each of the proxy's ports
// since GoHost started, for the node's status.
func (s *Supervisor) Handshakes() map[string]handshakes.Count {
	s.mu.Lock()
	defer s.mu.Unlock()
	return mergeHandshakes(s.earlier, s.latest)
}

func mergeHandshakes(earlier, latest map[string]handshakes.Count) map[string]handshakes.Count {
	merged := map[string]handshakes.Count{}
	for port, counted := range earlier {
		merged[port] = counted
	}
	for port, counted := range latest {
		before := merged[port]
		counted.Failed += before.Failed
		if counted.LastAt.IsZero() {
			counted.Last, counted.LastAt = before.Last, before.LastAt
		}
		merged[port] = counted
	}
	return merged
}

// Session talks to one proxy process, which reads in and writes out,
// until it goes or ctx is done. It returns why the conversation ended.
func (s *Supervisor) Session(ctx context.Context, in io.Reader, out io.Writer) error {
	p := contact.NewPipe(in, out)
	err := s.start(p)
	if err != nil {
		return err
	}
	defer s.end()

	pending := make(chan struct{}, maxPending)
	failed := make(chan error, 1)
	for ctx.Err() == nil {
		m, err := p.Receive()
		if err != nil {
			return err
		}
		switch m.Op {
		case contact.OpGetCertificate, contact.OpSign:
			select {
			case pending <- struct{}{}:
			default:
				reply := contact.Message{Op: answerTo(m.Op), ID: m.ID, Error: "GoHost is busy"}
				err = p.Send(reply)
				if err != nil {
					return err
				}
				continue
			}
			go func() {
				defer func() { <-pending }()
				err := p.Send(s.answer(m))
				if err != nil {
					select {
					case failed <- err:
					default:
					}
				}
			}()
		case contact.OpDrained:
			s.drained(m.Address)
		case contact.OpEvent:
			s.forward(m.Event)
		case contact.OpHandshakes:
			if len(m.Handshakes) > maxPorts {
				return fmt.Errorf("the proxy reported handshakes on %d ports", len(m.Handshakes))
			}
			s.mu.Lock()
			s.latest = m.Handshakes
			s.mu.Unlock()
		default:
			return fmt.Errorf("the proxy sent an unknown message %q", m.Op)
		}
		select {
		case err := <-failed:
			return err
		default:
		}
	}
	return ctx.Err()
}

// start makes p the running proxy's, and sends it the config and the
// active release.
func (s *Supervisor) start(p *contact.Pipe) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.config
	err := p.Send(contact.Message{Op: contact.OpConfig, Config: &config})
	if err != nil {
		return err
	}
	err = p.Send(contact.Message{Op: contact.OpRoute, Address: s.current, Limits: s.limits})
	if err != nil {
		return err
	}
	s.pipe = p
	return nil
}

// end forgets a proxy that has gone. Its requests went with it.
func (s *Supervisor) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pipe = nil
	for address := range s.waiting {
		s.finish(address)
	}
	s.earlier = mergeHandshakes(s.earlier, s.latest)
	s.latest = nil
}

// drained notes that the proxy has finished its requests to address.
func (s *Supervisor) drained(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if address != s.current {
		s.finish(address)
	}
}

// forward sends an event the proxy passed on, if it is one the proxy
// may send.
func (s *Supervisor) forward(event *contact.Event) {
	if event == nil || !slices.Contains(forwardedEvents, event.Event) {
		log.Print("GoHost proxy: refused an event the proxy may not send")
		return
	}
	if s.events.Check("", time.Now()) != 0 {
		return
	}
	level := events.Level(event.Level)
	if level != events.LevelError && level != events.LevelWarn {
		level = events.LevelInfo
	}
	// GoHost says where and when.
	sendEvent(events.Event{Level: level, Event: event.Event, Message: event.Message,
		Status: event.Status, URL: event.URL, Attributes: event.Attributes})
}

// sendEvent is replaced in tests.
var sendEvent = events.Send

func answerTo(op string) string {
	if op == contact.OpSign {
		return contact.OpSignature
	}
	return contact.OpCertificate
}

// answer works out the reply to a request for a certificate or a signature.
func (s *Supervisor) answer(request contact.Message) contact.Message {
	reply := contact.Message{Op: answerTo(request.Op), ID: request.ID}
	var err error
	if request.Op == contact.OpSign {
		reply.Signature, err = s.sign(request)
	} else {
		reply.Chain, reply.Key, err = s.getCertificate(request.Hello)
	}
	if err != nil {
		reply.Error = err.Error()
	}
	return reply
}

func (s *Supervisor) getCertificate(hello *contact.Hello) ([][]byte, string, error) {
	if hello == nil {
		return nil, "", errors.New("no ClientHello")
	}
	cert, err := s.certificate(hello.Info())
	if err != nil {
		return nil, "", err
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, "", errors.New("no certificate")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, "", errors.New("the certificate's key cannot sign")
	}
	id, err := s.keys.add(signer)
	if err != nil {
		return nil, "", err
	}
	return cert.Certificate, id, nil
}

func (s *Supervisor) sign(request contact.Message) ([]byte, error) {
	signer := s.keys.get(request.Key)
	if signer == nil {
		return nil, errors.New("no such key")
	}
	opts, err := signerOpts(request, signer.Public())
	if err != nil {
		return nil, err
	}
	return signer.Sign(rand.Reader, request.Digest, opts)
}

// signerOpts checks that a request to sign is one TLS makes with a key of
// that kind, and returns the options for the signer.
func signerOpts(request contact.Message, public crypto.PublicKey) (crypto.SignerOpts, error) {
	if len(request.Digest) == 0 || len(request.Digest) > maxDigest {
		return nil, fmt.Errorf("a digest of %d bytes", len(request.Digest))
	}
	if request.Hash == 0 {
		_, ok := public.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("only an Ed25519 key signs a contact.Message whole")
		}
		return crypto.Hash(0), nil
	}
	if !request.Hash.Available() || len(request.Digest) != request.Hash.Size() {
		return nil, errors.New("a digest that does not match its hash")
	}
	if request.PSS {
		_, ok := public.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("only an RSA key makes a PSS signature")
		}
		return &rsa.PSSOptions{SaltLength: request.SaltLength, Hash: request.Hash}, nil
	}
	return request.Hash, nil
}

// keyTable holds the private keys the proxy may name, each by a hash of
// its public key.
type keyTable struct {
	mu    sync.Mutex
	byID  map[string]crypto.Signer
	order []string
}

func (t *keyTable) add(signer crypto.Signer) (string, error) {
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(public)
	id := hex.EncodeToString(sum[:16])
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byID[id] != nil {
		return id, nil
	}
	if len(t.order) >= maxKeys {
		delete(t.byID, t.order[0])
		t.order = t.order[1:]
	}
	t.byID[id] = signer
	t.order = append(t.order, id)
	return id, nil
}

func (t *keyTable) get(id string) crypto.Signer {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byID[id]
}
