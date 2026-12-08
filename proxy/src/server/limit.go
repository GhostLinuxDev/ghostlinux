package server

import (
	"log"
	"net"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

const (
	// MaxConnections is how many connections port 443 holds open at once. It
	// bounds the memory and file descriptors that clients can take from the
	// proxy, each of which may also hold a connection to the app.
	MaxConnections = 2000
	// MaxConnectionsPerAddress is how many of those one address may hold on a
	// node that faces the public, so that one client cannot take them all. A
	// browser opens one or two, and an office behind one address a few dozen.
	MaxConnectionsPerAddress = 100
	// refusalLogInterval is the least time between log lines about refused
	// connections, so that a flood of them does not become a flood of lines.
	refusalLogInterval = time.Minute
)

// LimitConnections returns a listener that holds open at most total
// connections from listener, and at most perAddress of them from one
// address. A perAddress of 0 sets no limit for an address, for a node whose
// clients are a few ingress nodes. A connection past a limit is accepted and
// closed at once, before any TLS handshake, and one that is closed makes
// room for another.
func LimitConnections(listener net.Listener, total, perAddress int) net.Listener {
	return &limitListener{Listener: listener, total: total, perAddress: perAddress, byAddress: map[string]int{}}
}

type limitListener struct {
	net.Listener
	total, perAddress int

	mu sync.Mutex
	// open counts every connection held, and byAddress those of each address
	// that holds one.
	open      int
	byAddress map[string]int
	// refused counts connections closed since the last log line.
	refused int
	logged  time.Time
}

// Accept waits for the next connection that is within the limits.
func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// An IPv4 address, or an IPv6 /64, as for the request limits.
		address := ratelimit.AddressKey(conn.RemoteAddr().String())
		if l.admit(address) {
			return &limitedConn{Conn: conn, listener: l, address: address}, nil
		}
		_ = conn.Close()
	}
}

// admit counts a connection from address if it is within the limits and the
// address is not banned.
func (l *limitListener) admit(address string) bool {
	banned := bans.has(address, time.Now())
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case banned:
		l.refuse(address, "it is banned for probing")
		return false
	case l.open >= l.total:
		l.refuse(address, "the node holds the most it may")
		return false
	case l.perAddress > 0 && l.byAddress[address] >= l.perAddress:
		l.refuse(address, "its address holds the most one address may")
		return false
	}
	l.open++
	l.byAddress[address]++
	return true
}

// refuse notes a refused connection, and logs at most once in each
// refusalLogInterval. The caller holds mu.
func (l *limitListener) refuse(address, reason string) {
	l.refused++
	now := time.Now()
	if now.Sub(l.logged) < refusalLogInterval {
		return
	}
	log.Printf("Proxy HTTPS: refused %d connections, the last from %s because %s (%d open)", l.refused, address, reason, l.open)
	l.refused, l.logged = 0, now
}

// release makes room for the connection that closed.
func (l *limitListener) release(address string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	l.byAddress[address]--
	if l.byAddress[address] <= 0 {
		delete(l.byAddress, address)
	}
}

// limitedConn gives up its place when it is closed.
type limitedConn struct {
	net.Conn
	listener *limitListener
	address  string
	closed   sync.Once
}

// Close closes the connection. Only the first call makes room.
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.closed.Do(func() { c.listener.release(c.address) })
	return err
}
