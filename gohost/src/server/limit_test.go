package server

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
)

// offered is a connection a test hands to the listener. It opens no socket.
type offered struct {
	net.Conn
	remote net.Addr
	closes atomic.Int32
}

func (c *offered) RemoteAddr() net.Addr { return c.remote }

func (c *offered) Close() error {
	c.closes.Add(1)
	return nil
}

// offers is a listener that accepts the connections a test queues.
type offers struct {
	queue chan net.Conn
}

func (o *offers) Accept() (net.Conn, error) {
	conn, open := <-o.queue
	if !open {
		return nil, errors.New("listener closed")
	}
	return conn, nil
}

func (o *offers) Close() error   { return nil }
func (o *offers) Addr() net.Addr { return &net.TCPAddr{} }

// offer queues a connection from address and returns it.
func (o *offers) offer(address string) *offered {
	conn := &offered{remote: &net.TCPAddr{IP: net.ParseIP(address), Port: 1000}}
	o.queue <- conn
	return conn
}

func TestLimitConnectionsPerAddress(t *testing.T) {
	source := &offers{queue: make(chan net.Conn, 16)}
	listener := LimitConnections(source, 10, 2)
	accept := func() net.Conn {
		t.Helper()
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	first, second := source.offer("192.0.2.1"), source.offer("192.0.2.1")
	held := []net.Conn{accept(), accept()}
	// The third from one address is closed, and the next address is accepted
	// by the same call.
	third, other := source.offer("192.0.2.1"), source.offer("192.0.2.2")
	elsewhere := accept()
	if elsewhere.RemoteAddr() != other.remote {
		t.Fatalf("accepted %s, want the other address", elsewhere.RemoteAddr())
	}
	if third.closes.Load() != 1 || first.closes.Load() != 0 || second.closes.Load() != 0 || other.closes.Load() != 0 {
		t.Fatal("only the connection past its address's limit should be closed")
	}

	// Closing one makes room for one more from that address, and closing it
	// twice makes room only once.
	err := held[0].Close()
	if err != nil {
		t.Fatal(err)
	}
	_ = held[0].Close()
	fourth, fifth, last := source.offer("192.0.2.1"), source.offer("192.0.2.1"), source.offer("192.0.2.3")
	again := accept()
	if again.RemoteAddr() != fourth.remote || fourth.closes.Load() != 0 {
		t.Fatal("a closed connection made no room for its address")
	}
	final := accept()
	if final.RemoteAddr() != last.remote || fifth.closes.Load() != 1 {
		t.Fatal("closing a connection twice made room twice")
	}

	limited := listener.(*limitListener)
	limited.mu.Lock()
	open, addresses := limited.open, len(limited.byAddress)
	limited.mu.Unlock()
	if open != 4 || addresses != 3 {
		t.Fatalf("%d open from %d addresses, want 4 from 3", open, addresses)
	}
	// An address with nothing open is forgotten.
	for _, conn := range []net.Conn{held[1], again, elsewhere, final} {
		_ = conn.Close()
	}
	limited.mu.Lock()
	open, addresses = limited.open, len(limited.byAddress)
	limited.mu.Unlock()
	if open != 0 || addresses != 0 {
		t.Fatalf("%d open from %d addresses after closing all, want none", open, addresses)
	}
}

func TestLimitConnectionsInTotal(t *testing.T) {
	source := &offers{queue: make(chan net.Conn, 16)}
	// No limit for an address, as on a node behind ingress.
	listener := LimitConnections(source, 3, 0)
	var held []net.Conn
	for range 3 {
		source.offer("10.0.2.1")
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	// A full node closes whatever comes next, from any address.
	same, other := source.offer("10.0.2.1"), source.offer("10.0.2.2")
	close(source.queue)
	_, err := listener.Accept()
	if err == nil {
		t.Fatal("accepted a connection past the total")
	}
	if same.closes.Load() != 1 || other.closes.Load() != 1 {
		t.Fatal("connections past the total were left open")
	}
	_ = held[0].Close()
	limited := listener.(*limitListener)
	if !limited.admit("10.0.2.2") {
		t.Fatal("a closed connection made no room on a full node")
	}
}

// Many connections opening and closing at once leave the counts at zero.
func TestLimitConnectionsConcurrently(t *testing.T) {
	limited := LimitConnections(&offers{}, 50, 5).(*limitListener)
	var group sync.WaitGroup
	for worker := range 20 {
		group.Add(1)
		go func() {
			defer group.Done()
			address := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}[worker%3]
			for range 200 {
				if limited.admit(address) {
					conn := &limitedConn{Conn: &offered{}, listener: limited, address: address}
					_ = conn.Close()
				}
			}
		}()
	}
	group.Wait()
	if limited.open != 0 || len(limited.byAddress) != 0 {
		t.Fatalf("%d open from %d addresses after all closed", limited.open, len(limited.byAddress))
	}
}

// The proxy and the health check each bound their connections to the app,
// and leave room under GoHost's open file limit for as many clients.
func TestTransportLimitsAppConnections(t *testing.T) {
	transport := Transport("127.0.0.1:1")
	if transport.MaxConnsPerHost != MaxAppConnections || MaxAppConnections <= 0 {
		t.Fatalf("at most %d connections to the app, want %d", transport.MaxConnsPerHost, MaxAppConnections)
	}
	proxy, isTransport := Proxy("127.0.0.1:1", false).Transport.(*http.Transport)
	if !isTransport || proxy.MaxConnsPerHost != MaxAppConnections {
		t.Fatal("the proxy's connections to the app are not limited")
	}
}
