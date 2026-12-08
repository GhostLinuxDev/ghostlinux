package proxy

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
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/proxyhost"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
)

// keyless connects a proxy's client to GoHost's end of the contact, as the
// proxy process is, over in-memory pipes, and returns the client.
func keyless(t *testing.T, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *client {
	t.Helper()
	commandsIn, commandsOut := io.Pipe()
	reportsIn, reportsOut := io.Pipe()
	supervisor := proxyhost.NewSupervisor(contact.Config{Host: "192.0.2.1"}, certificate)
	go supervisor.Session(context.Background(), reportsIn, commandsOut)
	p := contact.NewPipe(commandsIn, reportsOut)
	c := newClient(p)
	go func() {
		defer c.close()
		for {
			m, err := p.Receive()
			if err != nil {
				return
			}
			if m.Op == contact.OpCertificate || m.Op == contact.OpSignature {
				c.answer(m)
			}
		}
	}()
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
// certificate from c.
func handshake(t *testing.T, c *client, pool *x509.CertPool, version uint16) error {
	t.Helper()
	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	server := tls.Server(serverEnd, &tls.Config{GetCertificate: c.GetCertificate})
	go server.Handshake()
	conn := tls.Client(clientEnd, &tls.Config{RootCAs: pool, ServerName: "192.0.2.1", MinVersion: version, MaxVersion: version})
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn.Handshake()
}

// The proxy serves TLS with keys only GoHost holds, of each kind and in each
// version of TLS it accepts.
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
		c := keyless(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			err := handshake(t, c, pool, version)
			if err != nil {
				t.Errorf("%s, TLS %x: %v", name, version, err)
			}
		}
	}
}

// A call fails once GoHost has gone.
func TestClientAfterGoHostGoes(t *testing.T) {
	commandsIn, _ := io.Pipe()
	_, reportsOut := io.Pipe()
	c := newClient(contact.NewPipe(commandsIn, reportsOut))
	c.close()
	_, err := c.call(context.Background(), contact.Message{Op: contact.OpSign})
	if err != contact.ErrClosed {
		t.Fatalf("call after close: %v", err)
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
