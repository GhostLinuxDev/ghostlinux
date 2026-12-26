package deploy

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"

	"testing"
	"time"
)

// TestMain lifts the request limits, which the tests of the API's handlers
// would pass in a moment. TestRequestLimits puts them back.
func TestMain(m *testing.M) {
	unlimitedRequests = true
	testenv.Main(m)
}

// A key gets a 429 from a route once it has sent it too many requests, while
// its other routes and other keys still answer, and the node's settings can
// lift the limits.
func TestRequestLimits(t *testing.T) {
	unlimitedRequests = false
	t.Cleanup(func() { unlimitedRequests = true })
	relaxed := false
	store := &Server{Root: t.TempDir(), App: "app", Keyring: testKeyring(t), Relaxed: func() bool { return relaxed }}
	api := store.Handler()
	send := func(key ed25519.PublicKey, method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: key}}}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	first, _, _ := ed25519.GenerateKey(nil)
	second, _, _ := ed25519.GenerateKey(nil)

	for i := range limitTrust.minute {
		if got := send(first, "PUT", "/v1/keys").Code; got == 429 {
			t.Fatalf("key list %d: got 429 within the limit", i+1)
		}
	}
	refused := send(first, "PUT", "/v1/keys")
	if refused.Code != 429 || refused.Header().Get("Retry-After") == "" {
		t.Fatalf("a key list past the limit: got %d with Retry-After %q, want 429 and a wait", refused.Code, refused.Header().Get("Retry-After"))
	}
	if got := send(second, "PUT", "/v1/keys").Code; got == 429 {
		t.Fatal("another key was refused for the first key's requests")
	}
	if got := send(first, "POST", "/v1/rollback").Code; got == 429 {
		t.Fatal("a rollback was refused for the key's key lists")
	}
	for i := range limitStatus.minute {
		if got := send(first, "GET", "/v1/status").Code; got != 200 {
			t.Fatalf("status %d: got %d, want 200", i+1, got)
		}
	}
	if got := send(first, "GET", "/v1/status").Code; got != 429 {
		t.Fatalf("a status past the limit: got %d, want 429", got)
	}
	relaxed = true
	if got := send(first, "GET", "/v1/status").Code; got != 200 {
		t.Fatalf("a status with the limits lifted: got %d, want 200", got)
	}
}

// addressedConn is a connection from a given address.
type addressedConn struct {
	net.Conn
	remote net.Addr
}

func (c addressedConn) RemoteAddr() net.Addr { return c.remote }

// The deploy API's port refuses an address that opens too many connections,
// bans one whose handshakes fail, and drops the oldest handshake to make room
// for a new one without touching the connections that finished theirs.
func TestConnectionLimits(t *testing.T) {
	now := time.Now()
	l := LimitConnections(nil)
	l.clock = func() time.Time { return now }
	var reported []string
	l.Banned = func(address string, bans uint64) { reported = append(reported, address) }
	open := func(address string) *limitedConn {
		t.Helper()
		server, client := net.Pipe()
		t.Cleanup(func() { client.Close() })
		conn := addressedConn{server, &net.TCPAddr{IP: net.ParseIP(address), Port: 4000}}
		admitted, dropped := l.admit(conn, address)
		if dropped != nil {
			_ = dropped.Conn.Close()
		}
		if admitted == nil {
			_ = server.Close()
		}
		return admitted
	}

	// An operator: each connection finishes its handshake and closes.
	for i := range connectionsPerMinute {
		conn := open("192.0.2.1")
		if conn == nil {
			t.Fatalf("connection %d was refused within the limit", i+1)
		}
		l.establish(conn)
		_ = conn.Close()
	}
	if open("192.0.2.1") != nil {
		t.Fatal("a connection past the limit for a minute was admitted")
	}
	now = now.Add(time.Minute)
	if conn := open("192.0.2.1"); conn == nil {
		t.Fatal("a connection in the next minute was refused")
	} else {
		l.establish(conn)
		_ = conn.Close()
	}

	// A client offering only TLS 1.2 fails each handshake. The first
	// failure beyond the limit bans its address.
	l.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	for range allowedFailures + 1 {
		server, client := net.Pipe()
		conn, _ := l.admit(server, "192.0.2.2")
		if conn == nil {
			t.Fatal("a connection was refused before the ban")
		}
		go func() {
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
			_ = tls.Client(client, &tls.Config{ServerName: "test.localhost", MaxVersion: tls.VersionTLS12}).Handshake()
		}()
		l.handshake(conn)
	}
	if open("192.0.2.2") != nil {
		t.Fatal("a banned address was admitted")
	}
	if len(reported) != 1 || reported[0] != "192.0.2.2" {
		t.Fatalf("reported bans %v, want one of 192.0.2.2", reported)
	}
	now = now.Add(connectionBan)
	if conn := open("192.0.2.2"); conn == nil {
		t.Fatal("an address was refused after its ban ended")
	} else {
		l.establish(conn)
		_ = conn.Close()
	}

	// A flood from many addresses: the operator's connection, which finished
	// its handshake, stays, and each new handshake takes the oldest's place.
	operator := open("192.0.2.1")
	l.establish(operator)
	var flood []*limitedConn
	for i := range maxHandshakes + 1 {
		flood = append(flood, open(fmt.Sprintf("198.51.100.%d", i+1)))
	}
	if len(l.handshaking) != maxHandshakes || l.established != 1 {
		t.Fatalf("after a flood: %d handshakes, %d open", len(l.handshaking), l.established)
	}
	if flood[0].state != stateGone || flood[1].state != stateHandshaking || operator.state != stateEstablished {
		t.Fatal("the flood did not drop the oldest handshake alone")
	}
	// The dropped handshake is not a failure of its address.
	_ = flood[0].Close()
	if l.banned(flood[0].address, now) {
		t.Fatal("a dropped handshake banned its address")
	}

	// With the limits lifted, an address opens as many as it likes.
	l.Relaxed = func() bool { return true }
	for range connectionsPerHour + 1 {
		conn := open("192.0.2.3")
		if conn == nil {
			t.Fatal("a connection was refused with the limits lifted")
		}
		_ = conn.Close()
	}
}

// The deploy API's port closes a connection from an address it does not
// allow before its handshake.
func TestConnectionsAllowed(t *testing.T) {
	conns := make(chan net.Conn)
	l := LimitConnections(pipeListener{conns})
	l.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	l.Allowed = func(address netip.Addr) bool { return address == netip.MustParseAddr("192.0.2.1") }
	go l.Accept()
	defer l.Close()
	connect := func(address string) net.Conn {
		server, client := net.Pipe()
		t.Cleanup(func() { client.Close() })
		conns <- addressedConn{server, &net.TCPAddr{IP: net.ParseIP(address), Port: 4000}}
		return client
	}

	stranger := connect("203.0.113.9")
	_ = stranger.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := stranger.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("a connection from an address not allowed: read %v, want it closed", err)
	}

	// A net.Pipe write completes only when the TLS server starts reading.
	allowed := connect("192.0.2.1")
	_ = allowed.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = allowed.Write([]byte{0x16}) // TLS handshake record
	if err != nil {
		t.Fatalf("an allowed connection did not start its handshake: %v", err)
	}
}
