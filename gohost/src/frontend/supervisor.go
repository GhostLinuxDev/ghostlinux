package frontend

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

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

const (
	// maxPending bounds the certificates and signatures GoHost works on for
	// the frontend at once. Past it, a request is refused, and that
	// handshake fails.
	maxPending = 64
	// maxKeys bounds the private keys the frontend may name. A renewed
	// certificate brings a new key, and the oldest is forgotten.
	maxKeys = 16
	// maxDigest bounds what GoHost signs. An Ed25519 key signs the whole
	// message, which in a handshake is a few hundred bytes.
	maxDigest = 1024
	// maxPorts bounds the ports the frontend reports handshakes for.
	maxPorts = 4
)

// forwardedEvents are the events GoHost sends for the frontend. It sends no
// other, so a frontend that has been taken over cannot report a deploy.
var forwardedEvents = []string{"gohost.address_banned", "gohost.plain_http_refused"}

// Supervisor is GoHost's end of the conversation with the frontend. It
// outlives each frontend process, so a new one is told where the active
// release is, and the counts of failed handshakes carry on.
type Supervisor struct {
	config      Config
	certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	keys        keyTable
	events      *ratelimit.Limiter

	mu sync.Mutex
	// pipe reaches the running frontend, and is nil while none runs.
	pipe    *pipe
	current string
	// waiting holds, for each release requests moved away from, a channel
	// closed once the frontend has finished its requests.
	waiting map[string]chan struct{}
	// earlier counts the failed handshakes of frontends that have exited,
	// and latest those of the running one.
	earlier map[string]server.Handshakes
	latest  map[string]server.Handshakes
}

// NewSupervisor returns a Supervisor for a frontend that serves config with
// the certificates certificate returns, whose keys stay in GoHost.
func NewSupervisor(config Config, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *Supervisor {
	return &Supervisor{
		config:      config,
		certificate: certificate,
		keys:        keyTable{byID: map[string]crypto.Signer{}},
		events:      ratelimit.New(30, time.Minute),
		waiting:     map[string]chan struct{}{},
		earlier:     map[string]server.Handshakes{},
	}
}

// Route sends the frontend's new requests to address, or answers them with
// 503 when address is "". A frontend started later is told too.
func (s *Supervisor) Route(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.current
	s.current = address
	// With no frontend running, no request is left with the previous one.
	if s.pipe != nil && previous != "" && previous != address && s.waiting[previous] == nil {
		s.waiting[previous] = make(chan struct{})
	}
	s.finish(address)
	if s.pipe == nil {
		return
	}
	err := s.pipe.send(message{Op: opRoute, Address: address})
	if err != nil {
		log.Printf("GoHost HTTPS: tell the frontend to route to %q: %v", address, err)
	}
}

// Drained returns a channel closed once the frontend has no request left
// with address. With no frontend running, none is.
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

// Handshakes returns the failed handshakes on each of the frontend's ports
// since GoHost started, for the node's status.
func (s *Supervisor) Handshakes() map[string]server.Handshakes {
	s.mu.Lock()
	defer s.mu.Unlock()
	return mergeHandshakes(s.earlier, s.latest)
}

func mergeHandshakes(earlier, latest map[string]server.Handshakes) map[string]server.Handshakes {
	merged := map[string]server.Handshakes{}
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

// Session talks to one frontend process, which reads in and writes out,
// until it goes or ctx is done. It returns why the conversation ended.
func (s *Supervisor) Session(ctx context.Context, in io.Reader, out io.Writer) error {
	p := newPipe(in, out)
	err := s.start(p)
	if err != nil {
		return err
	}
	defer s.end()

	pending := make(chan struct{}, maxPending)
	failed := make(chan error, 1)
	for ctx.Err() == nil {
		m, err := p.receive()
		if err != nil {
			return err
		}
		switch m.Op {
		case opGetCertificate, opSign:
			select {
			case pending <- struct{}{}:
			default:
				reply := message{Op: answerTo(m.Op), ID: m.ID, Error: "GoHost is busy"}
				err = p.send(reply)
				if err != nil {
					return err
				}
				continue
			}
			go func() {
				defer func() { <-pending }()
				err := p.send(s.answer(m))
				if err != nil {
					select {
					case failed <- err:
					default:
					}
				}
			}()
		case opDrained:
			s.drained(m.Address)
		case opEvent:
			s.forward(m.Event)
		case opHandshakes:
			if len(m.Handshakes) > maxPorts {
				return fmt.Errorf("the frontend reported handshakes on %d ports", len(m.Handshakes))
			}
			s.mu.Lock()
			s.latest = m.Handshakes
			s.mu.Unlock()
		default:
			return fmt.Errorf("the frontend sent an unknown message %q", m.Op)
		}
		select {
		case err := <-failed:
			return err
		default:
		}
	}
	return ctx.Err()
}

// start makes p the running frontend's, and sends it the config and the
// active release.
func (s *Supervisor) start(p *pipe) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.config
	err := p.send(message{Op: opConfig, Config: &config})
	if err != nil {
		return err
	}
	err = p.send(message{Op: opRoute, Address: s.current})
	if err != nil {
		return err
	}
	s.pipe = p
	return nil
}

// end forgets a frontend that has gone. Its requests went with it.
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

// drained notes that the frontend has finished its requests to address.
func (s *Supervisor) drained(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if address != s.current {
		s.finish(address)
	}
}

// forward sends an event the frontend passed on, if it is one the frontend
// may send.
func (s *Supervisor) forward(event *events.Event) {
	if event == nil || !slices.Contains(forwardedEvents, event.Event) {
		log.Print("GoHost HTTPS: refused an event the frontend may not send")
		return
	}
	if s.events.Check("", time.Now()) != 0 {
		return
	}
	// GoHost says where and when.
	event.Source, event.Node, event.Release = "", "", ""
	event.Time = time.Time{}
	events.Send(*event)
}

func answerTo(op string) string {
	if op == opSign {
		return opSignature
	}
	return opCertificate
}

// answer works out the reply to a request for a certificate or a signature.
func (s *Supervisor) answer(request message) message {
	reply := message{Op: answerTo(request.Op), ID: request.ID}
	var err error
	if request.Op == opSign {
		reply.Signature, err = s.sign(request)
	} else {
		reply.Chain, reply.Key, err = s.getCertificate(request.Hello)
	}
	if err != nil {
		reply.Error = err.Error()
	}
	return reply
}

func (s *Supervisor) getCertificate(hello *Hello) ([][]byte, string, error) {
	if hello == nil {
		return nil, "", errors.New("no ClientHello")
	}
	cert, err := s.certificate(hello.info())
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

func (s *Supervisor) sign(request message) ([]byte, error) {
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
func signerOpts(request message, public crypto.PublicKey) (crypto.SignerOpts, error) {
	if len(request.Digest) == 0 || len(request.Digest) > maxDigest {
		return nil, fmt.Errorf("a digest of %d bytes", len(request.Digest))
	}
	if request.Hash == 0 {
		_, ok := public.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("only an Ed25519 key signs a message whole")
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

// keyTable holds the private keys the frontend may name, each by a hash of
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
