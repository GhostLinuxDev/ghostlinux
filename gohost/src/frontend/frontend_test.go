package frontend

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
)

// connected is a Supervisor talking to a frontend's client over in-memory
// pipes, as GoHost talks to the frontend process.
type connected struct {
	supervisor *Supervisor
	client     *client
	// frontend is the frontend's end, for messages the client does not send.
	frontend *pipe
	routes   chan string
	session  chan error
}

func connect(t *testing.T, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *connected {
	t.Helper()
	commandsIn, commandsOut := io.Pipe()
	reportsIn, reportsOut := io.Pipe()
	c := &connected{
		supervisor: NewSupervisor(Config{Host: "192.0.2.1"}, certificate),
		frontend:   newPipe(commandsIn, reportsOut),
		routes:     make(chan string, 10),
		session:    make(chan error, 1),
	}
	c.client = newClient(c.frontend)
	go func() { c.session <- c.supervisor.Session(context.Background(), reportsIn, commandsOut) }()
	first, err := c.frontend.receive()
	if err != nil || first.Op != opConfig || first.Config.Host != "192.0.2.1" {
		t.Fatalf("first message %+v, %v", first, err)
	}
	go func() {
		defer c.client.close()
		for {
			m, err := c.frontend.receive()
			if err != nil {
				return
			}
			switch m.Op {
			case opRoute:
				c.routes <- m.Address
			default:
				c.client.answer(m)
			}
		}
	}()
	if route := <-c.routes; route != "" {
		t.Fatalf("first route %q", route)
	}
	t.Cleanup(func() {
		commandsIn.Close()
		reportsOut.Close()
	})
	return c
}

// selfSigned returns a certificate for 192.0.2.1 with key, and a pool that
// trusts it.
func selfSigned(t *testing.T, key crypto.Signer) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node"},
		IPAddresses:  []net.IP{net.ParseIP("192.0.2.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// handshake runs a TLS handshake over net.Pipe whose server gets its
// certificate from the frontend's client.
func handshake(t *testing.T, c *connected, pool *x509.CertPool, version uint16) error {
	t.Helper()
	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	server := tls.Server(serverEnd, &tls.Config{GetCertificate: c.client.GetCertificate})
	go server.Handshake()
	conn := tls.Client(clientEnd, &tls.Config{RootCAs: pool, ServerName: "192.0.2.1", MinVersion: version, MaxVersion: version})
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn.Handshake()
}

// The frontend serves TLS with keys only GoHost holds, of each kind and in
// each version of TLS it accepts.
func TestHandshakeWithKeyInGoHost(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"ECDSA": ecdsaKey, "RSA": rsaKey} {
		cert, pool := selfSigned(t, key)
		c := connect(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			err := handshake(t, c, pool, version)
			if err != nil {
				t.Errorf("%s, TLS %x: %v", name, version, err)
			}
		}
	}
}

// GoHost signs only with a key it gave the frontend, and only what TLS asks
// a key of that kind to sign.
func TestSignRefusals(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := selfSigned(t, key)
	c := connect(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
	served, err := c.client.GetCertificate(&tls.ClientHelloInfo{ServerName: "node.test"})
	if err != nil {
		t.Fatal(err)
	}
	id := served.PrivateKey.(*remoteKey).id
	digest := make([]byte, 32)
	for name, request := range map[string]message{
		"an unknown key":         {Key: "nope", Digest: digest, Hash: crypto.SHA256},
		"a digest of wrong size": {Key: id, Digest: digest[:20], Hash: crypto.SHA256},
		"a whole message":        {Key: id, Digest: digest},
		"PSS from ECDSA":         {Key: id, Digest: digest, Hash: crypto.SHA256, PSS: true},
		"a long message":         {Key: id, Digest: make([]byte, maxDigest+1)},
	} {
		request.Op = opSign
		_, err := c.client.call(context.Background(), request)
		if err == nil {
			t.Errorf("signed %s", name)
		}
	}
	_, err = c.client.call(context.Background(), message{Op: opSign, Key: id, Digest: digest, Hash: crypto.SHA256})
	if err != nil {
		t.Fatalf("a good request: %v", err)
	}
}

// A release requests were moved away from drains once the frontend says so,
// or at once when the frontend goes.
func TestDrained(t *testing.T) {
	c := connect(t, nil)
	c.supervisor.Route("127.0.0.1:1001")
	<-c.routes
	c.supervisor.Route("127.0.0.1:1002")
	<-c.routes
	first := c.supervisor.Drained("127.0.0.1:1001")
	if closed(first) {
		t.Fatal("drained before the frontend said so")
	}
	err := c.frontend.send(message{Op: opDrained, Address: "127.0.0.1:1002"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.frontend.send(message{Op: opDrained, Address: "127.0.0.1:1001"})
	if err != nil {
		t.Fatal(err)
	}
	wait(t, first)
	if !closed(c.supervisor.Drained("127.0.0.1:1001")) {
		t.Fatal("a drained address is waited for")
	}

	c.supervisor.Route("127.0.0.1:1003")
	<-c.routes
	second := c.supervisor.Drained("127.0.0.1:1002")
	if closed(second) {
		t.Fatal("the active release's drained message counted")
	}
	err = c.frontend.send(message{Op: "nonsense"})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-c.session; err == nil || !strings.Contains(err.Error(), "unknown message") {
		t.Fatalf("session ended with %v", err)
	}
	wait(t, second)
}

// A line longer than maxMessage ends the session.
func TestLongMessage(t *testing.T) {
	c := connect(t, nil)
	// GoHost stops reading at the limit, so the rest of the line is never
	// read and the write never finishes.
	go c.frontend.out.Write([]byte(`{"op":"event","x":"` + strings.Repeat("a", maxMessage) + "\"}\n"))
	if err := <-c.session; err == nil {
		t.Fatal("the session went on")
	}
}

// Only the frontend's own events are sent, under GoHost's source and time.
func TestForwardedEvents(t *testing.T) {
	var mu sync.Mutex
	var sent []events.Event
	events.Forward(func(e events.Event) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, e)
	})
	defer events.Forward(nil)
	s := NewSupervisor(Config{}, nil)
	s.forward(&events.Event{Event: "deploy.activated"})
	s.forward(&events.Event{Event: "gohost.address_banned", Source: "forged", Time: time.Unix(1, 0)})
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0].Event != "gohost.address_banned" || sent[0].Source != "" || !sent[0].Time.IsZero() {
		t.Fatalf("sent %+v", sent)
	}
}

// blockingTransport holds each request until release is closed.
type blockingTransport struct {
	started chan string
	release chan struct{}
}

func (b *blockingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b.started <- r.URL.Host
	<-b.release
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
}

// The router counts requests to each release and says when one that is no
// longer current has none left.
func TestRouterDrains(t *testing.T) {
	transport := &blockingTransport{started: make(chan string, 1), release: make(chan struct{})}
	drained := make(chan string, 10)
	r := newRouter(false, func(address string) { drained <- address })
	r.proxy = func(address string) *httputil.ReverseProxy {
		target := &url.URL{Scheme: "http", Host: address}
		return &httputil.ReverseProxy{
			Rewrite:   func(p *httputil.ProxyRequest) { p.SetURL(target) },
			Transport: transport,
		}
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("with no release: %d", w.Code)
	}

	r.route("a:1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	if host := <-transport.started; host != "a:1" {
		t.Fatalf("sent to %q", host)
	}
	r.route("b:2")
	select {
	case address := <-drained:
		t.Fatalf("%s drained with a request left", address)
	default:
	}
	close(transport.release)
	<-done
	if address := <-drained; address != "a:1" {
		t.Fatalf("drained %q", address)
	}
	// b:2 has had no request, so moving away from it drains it at once.
	r.route("")
	if address := <-drained; address != "b:2" {
		t.Fatalf("drained %q", address)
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
