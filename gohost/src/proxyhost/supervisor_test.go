package proxyhost

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
)

// proxyEnd is a Supervisor's session with a stand-in for the proxy, over
// in-memory pipes.
type proxyEnd struct {
	supervisor *Supervisor
	pipe       *contact.Pipe
	// raw is the proxy's end of the reports pipe, for lines Pipe would not
	// send.
	raw     io.Writer
	session chan error
	// received holds what GoHost sent. A real pipe holds a little, and
	// io.Pipe nothing, so the proxy's end reads all the time.
	received chan contact.Message
}

func connect(t *testing.T, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *proxyEnd {
	t.Helper()
	commandsIn, commandsOut := io.Pipe()
	reportsIn, reportsOut := io.Pipe()
	p := &proxyEnd{
		supervisor: NewSupervisor(contact.Config{Host: "192.0.2.1"}, certificate),
		pipe:       contact.NewPipe(commandsIn, reportsOut),
		raw:        reportsOut,
		session:    make(chan error, 1),
		received:   make(chan contact.Message, 100),
	}
	go func() { p.session <- p.supervisor.Session(context.Background(), reportsIn, commandsOut) }()
	go func() {
		defer close(p.received)
		for {
			m, err := p.pipe.Receive()
			if err != nil {
				return
			}
			p.received <- m
		}
	}()
	first := p.receive(t)
	if first.Op != contact.OpConfig || first.Config.Host != "192.0.2.1" || first.Config.Version != contact.Version {
		t.Fatalf("first message %+v", first)
	}
	if route := p.receive(t); route.Op != contact.OpRoute || route.Address != "" {
		t.Fatalf("first route %+v", route)
	}
	t.Cleanup(func() {
		commandsIn.Close()
		reportsOut.Close()
	})
	return p
}

func (p *proxyEnd) receive(t *testing.T) contact.Message {
	t.Helper()
	select {
	case m, ok := <-p.received:
		if !ok {
			t.Fatal("GoHost closed the pipe")
		}
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("GoHost sent nothing")
		return contact.Message{}
	}
}

func (p *proxyEnd) send(t *testing.T, m contact.Message) {
	t.Helper()
	err := p.pipe.Send(m)
	if err != nil {
		t.Fatal(err)
	}
}

// call sends a request and returns GoHost's answer.
func (p *proxyEnd) call(t *testing.T, request contact.Message) contact.Message {
	t.Helper()
	request.ID = 7
	p.send(t, request)
	reply := p.receive(t)
	if reply.ID != 7 {
		t.Fatalf("answer %+v", reply)
	}
	return reply
}

func selfSigned(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// GoHost signs only with a key it gave the proxy, and only what TLS asks a
// key of that kind to sign.
func TestSignRefusals(t *testing.T) {
	cert := selfSigned(t)
	p := connect(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
	served := p.call(t, contact.Message{Op: contact.OpGetCertificate, Hello: &contact.Hello{ServerName: "node.test"}})
	if served.Error != "" || len(served.Chain) != 1 || served.Key == "" {
		t.Fatalf("certificate %+v", served)
	}
	digest := make([]byte, 32)
	for name, request := range map[string]contact.Message{
		"an unknown key":         {Key: "nope", Digest: digest, Hash: crypto.SHA256},
		"a digest of wrong size": {Key: served.Key, Digest: digest[:20], Hash: crypto.SHA256},
		"a whole message":        {Key: served.Key, Digest: digest},
		"PSS from ECDSA":         {Key: served.Key, Digest: digest, Hash: crypto.SHA256, PSS: true},
		"a long message":         {Key: served.Key, Digest: make([]byte, maxDigest+1)},
	} {
		request.Op = contact.OpSign
		reply := p.call(t, request)
		if reply.Error == "" {
			t.Errorf("signed %s", name)
		}
	}
	reply := p.call(t, contact.Message{Op: contact.OpSign, Key: served.Key, Digest: digest, Hash: crypto.SHA256})
	if reply.Error != "" || len(reply.Signature) == 0 {
		t.Fatalf("a good request: %+v", reply)
	}
}

// A release requests were moved away from drains once the proxy says so, or
// at once when the proxy goes.
func TestDrained(t *testing.T) {
	p := connect(t, nil)
	p.supervisor.Route("127.0.0.1:1001", contact.Limits{})
	p.receive(t)
	// The proxy is told the limits a release asked for with its address.
	limits := contact.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}
	p.supervisor.Route("127.0.0.1:1002", limits)
	routed := p.receive(t)
	if routed.Op != contact.OpRoute || routed.Address != "127.0.0.1:1002" || routed.Limits != limits {
		t.Fatalf("the route sent to the proxy: %+v", routed)
	}
	first := p.supervisor.Drained("127.0.0.1:1001")
	if closed(first) {
		t.Fatal("drained before the proxy said so")
	}
	p.send(t, contact.Message{Op: contact.OpDrained, Address: "127.0.0.1:1002"})
	p.send(t, contact.Message{Op: contact.OpDrained, Address: "127.0.0.1:1001"})
	wait(t, first)
	if !closed(p.supervisor.Drained("127.0.0.1:1001")) {
		t.Fatal("a drained address is waited for")
	}

	p.supervisor.Route("127.0.0.1:1003", contact.Limits{})
	p.receive(t)
	second := p.supervisor.Drained("127.0.0.1:1002")
	if closed(second) {
		t.Fatal("the active release's drained message counted")
	}
	p.send(t, contact.Message{Op: "nonsense"})
	if err := <-p.session; err == nil || !strings.Contains(err.Error(), "unknown message") {
		t.Fatalf("session ended with %v", err)
	}
	wait(t, second)
}

// With no proxy running, a deploy does not wait for a drain.
func TestDrainedWithNoProxy(t *testing.T) {
	s := NewSupervisor(contact.Config{}, nil)
	s.Route("127.0.0.1:1001", contact.Limits{})
	s.Route("127.0.0.1:1002", contact.Limits{})
	if !closed(s.Drained("127.0.0.1:1001")) {
		t.Fatal("waiting for a proxy that is not running")
	}
}

// A line longer than MaxMessage ends the session.
func TestLongMessage(t *testing.T) {
	p := connect(t, nil)
	line := `{"op":"event","address":"` + strings.Repeat("a", contact.MaxMessage) + "\"}\n"
	// GoHost stops reading at the limit, so the rest of the line is never
	// read and the write never finishes.
	go p.raw.Write([]byte(line))
	if err := <-p.session; err == nil {
		t.Fatal("the session went on")
	}
}

// Only the proxy's own events are sent, at a level GoHost knows.
func TestForwardedEvents(t *testing.T) {
	var sent []events.Event
	sendEvent = func(e events.Event) { sent = append(sent, e) }
	defer func() { sendEvent = events.Send }()
	s := NewSupervisor(contact.Config{}, nil)
	s.forward(&contact.Event{Event: "deploy.activated", Level: contact.LevelInfo})
	s.forward(&contact.Event{Event: "gohost.address_banned", Level: 3})
	if len(sent) != 1 || sent[0].Event != "gohost.address_banned" || sent[0].Level != events.LevelInfo {
		t.Fatalf("sent %+v", sent)
	}
}

// The counts of failed handshakes carry on when a proxy is replaced.
func TestHandshakesCarryOn(t *testing.T) {
	s := NewSupervisor(contact.Config{}, nil)
	at := time.Now()
	s.latest = map[string]handshakes.Count{"https": {Failed: 2, Last: "first", LastAt: at}}
	s.end()
	s.latest = map[string]handshakes.Count{"https": {Failed: 3}}
	got := s.Handshakes()["https"]
	if got.Failed != 5 || got.Last != "first" || !got.LastAt.Equal(at) {
		t.Fatalf("counted %+v", got)
	}
}

func closed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

func wait(t *testing.T, channel <-chan struct{}) {
	t.Helper()
	select {
	case <-channel:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
	}
}
