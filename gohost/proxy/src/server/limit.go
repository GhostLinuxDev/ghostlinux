package server

import (
	"log"
	"net"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

const (
	// Each client may tie up an upstream connection and its descriptor too.
	MaxConnections = 2000
	// Leave room for shared office addresses without letting one client
	// exhaust the pool.
	MaxConnectionsPerAddress = 100
	// Rate-limit refusal logs during floods.
	refusalLogInterval = time.Minute
)

// LimitConnections enforces total and per-address caps. Excess connections close
// before TLS and closed connections release their slots.
func LimitConnections(listener net.Listener, total, perAddress int) net.Listener {
	return &limitListener{Listener: listener, total: total, perAddress: perAddress, byAddress: map[string]int{}}
}

type limitListener struct {
	net.Listener
	total, perAddress int

	mu        sync.Mutex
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
	case l.byAddress[address] >= l.perAddress:
		l.refuse(address, "its address holds the most one address may")
		return false
	}
	l.open++
	l.byAddress[address]++
	return true
}

// Caller holds mu. Rate-limit refusal logs.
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
