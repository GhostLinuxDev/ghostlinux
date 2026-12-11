package deploy

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// The limits on connections to the deploy API, which is the one port GoHost
// itself serves to the network. ghost opens one connection for a command, so
// an operator needs a few in a minute. Every count is kept in memory and
// starts again when GoHost restarts.
const (
	// maxHandshakes is how many connections may be in their TLS handshake at
	// once. One more closes the oldest of them and takes its place, so that
	// clients who never finish a handshake cannot hold the port: a client
	// with a key finishes in a fraction of a second.
	maxHandshakes = 16
	// maxHandshakesPerAddress is how many of those one address may hold.
	maxHandshakesPerAddress = 2
	// maxEstablished is how many connections may be open once a client has
	// proved it holds an accepted key. They are counted apart from the
	// handshakes, so that no client without a key can take their places.
	maxEstablished = 32
	// connectionsPerMinute and connectionsPerHour are how many connections
	// one address may open.
	connectionsPerMinute = 6
	connectionsPerHour   = 30
	// allowedFailures is how many handshakes from one address may fail in
	// each connectionBan. The next one bans the address for that long, and
	// its connections are then closed before TLS.
	allowedFailures = 2
	connectionBan   = 30 * time.Minute
	// maxConnectionBans is how many addresses are banned at once, which
	// bounds the memory a scanner with many addresses can take.
	maxConnectionBans = 4096
	// connectionLogInterval is the least time between log lines about
	// refused connections, and between reports of bans.
	connectionLogInterval = time.Minute
)

// Connections is a listener for the deploy API that limits the connections
// it gives out. A connection past a limit is accepted and closed at once,
// before any TLS handshake. Serve it with a server whose ConnState is
// Established.
type Connections struct {
	net.Listener
	// Relaxed reports whether the node's settings lift the limits on each
	// address, as the checks' do. The limits on the whole port stay.
	Relaxed func() bool
	// Banned is told of a ban and how many there were since it was last
	// told, at most once in each connectionLogInterval.
	Banned func(address string, bans uint64)

	clock func() time.Time

	mu sync.Mutex
	// handshaking holds the connections that have not finished their TLS
	// handshake, oldest first.
	handshaking          []*limitedConn
	handshakingByAddress map[string]int
	established          int
	perMinute, perHour   *ratelimit.Limiter
	failures             *ratelimit.Limiter
	bans                 map[string]time.Time
	counts               ConnectionCounts
	// unlogged counts refusals since the last log line, and unreported bans
	// since Banned was last told.
	unlogged, unreported uint64
	logged, reported     time.Time
}

// ConnectionCounts says what the deploy API's port has refused since boot,
// and what it holds now, for the node's status.
type ConnectionCounts struct {
	// Refused counts connections closed before TLS: from a banned address,
	// or from one that opened or held too many.
	Refused uint64 `json:"refused"`
	// Dropped counts handshakes cut short to make room for a newer one, and
	// connections closed because too many were open.
	Dropped uint64 `json:"dropped"`
	// Bans counts the bans since boot, and Banned the addresses banned now.
	Bans        uint64 `json:"bans"`
	Banned      int    `json:"banned"`
	Handshaking int    `json:"handshaking"`
	Open        int    `json:"open"`
	// Relaxed is set when the node's settings lift the limits on each address.
	Relaxed bool `json:"relaxed,omitempty"`
}

// LimitConnections returns a listener that gives out the connections of
// listener within the deploy API's limits.
func LimitConnections(listener net.Listener) *Connections {
	return &Connections{
		Listener:             listener,
		clock:                time.Now,
		handshakingByAddress: map[string]int{},
		perMinute:            ratelimit.New(connectionsPerMinute, time.Minute),
		perHour:              ratelimit.New(connectionsPerHour, time.Hour),
		failures:             ratelimit.New(allowedFailures, connectionBan),
		bans:                 map[string]time.Time{},
	}
}

// Accept waits for the next connection that is within the limits.
func (l *Connections) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// An IPv4 address, or an IPv6 /64, as for the request limits.
		address := ratelimit.AddressKey(conn.RemoteAddr().String())
		limited, dropped := l.admit(conn, address)
		if dropped != nil {
			// Its handshake fails, and the server then closes it.
			_ = dropped.Conn.Close()
		}
		if limited != nil {
			return limited, nil
		}
		_ = conn.Close()
	}
}

// Established is the ConnState of the server that serves the listener. It
// notes that a connection has finished its TLS handshake, which the server
// reports once the first request starts to arrive.
func Established(conn net.Conn, state http.ConnState) {
	if state != http.StateActive {
		return
	}
	secured, ok := conn.(*tls.Conn)
	if ok {
		conn = secured.NetConn()
	}
	limited, ok := conn.(*limitedConn)
	if ok {
		limited.listener.establish(limited)
	}
}

// Counts returns what the port has refused and what it holds.
func (l *Connections) Counts() ConnectionCounts {
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forgetEndedBans(now)
	counts := l.counts
	counts.Banned, counts.Handshaking, counts.Open = len(l.bans), len(l.handshaking), l.established
	counts.Relaxed = l.relaxed()
	return counts
}

func (l *Connections) relaxed() bool {
	return l.Relaxed != nil && l.Relaxed()
}

// admit returns conn as a connection in its handshake if its address is
// within the limits, and the older handshake it takes the place of, if any,
// for the caller to close.
func (l *Connections) admit(conn net.Conn, address string) (admitted, dropped *limitedConn) {
	now := l.clock()
	relaxed := l.relaxed()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !relaxed {
		switch {
		case l.banned(address, now):
			l.refuse(address, "it is banned for failed handshakes", now)
			return nil, nil
		case l.handshakingByAddress[address] >= maxHandshakesPerAddress:
			l.refuse(address, "its address has the most handshakes one address may", now)
			return nil, nil
		case l.perHour.Wait(address, now) != 0 || l.perMinute.Check(address, now) != 0 || l.perHour.Check(address, now) != 0:
			l.refuse(address, "its address opened the most connections one address may", now)
			return nil, nil
		}
	}
	if len(l.handshaking) >= maxHandshakes {
		// No failure is counted against the one dropped, which may be an
		// operator's among a flood.
		dropped = l.handshaking[0]
		l.forget(dropped)
		l.counts.Dropped++
	}
	admitted = &limitedConn{Conn: conn, listener: l, address: address, state: stateHandshaking}
	l.handshaking = append(l.handshaking, admitted)
	l.handshakingByAddress[address]++
	return admitted, dropped
}

// forget takes conn out of the handshakes. The caller holds mu.
func (l *Connections) forget(conn *limitedConn) {
	for i, held := range l.handshaking {
		if held == conn {
			l.handshaking = append(l.handshaking[:i], l.handshaking[i+1:]...)
			break
		}
	}
	l.handshakingByAddress[conn.address]--
	if l.handshakingByAddress[conn.address] <= 0 {
		delete(l.handshakingByAddress, conn.address)
	}
	conn.state = stateGone
}

// establish counts conn among the open connections once its handshake is
// done, and closes it if there are too many.
func (l *Connections) establish(conn *limitedConn) {
	l.mu.Lock()
	if conn.state != stateHandshaking {
		l.mu.Unlock()
		return
	}
	l.forget(conn)
	if l.established >= maxEstablished {
		l.counts.Dropped++
		l.mu.Unlock()
		_ = conn.Conn.Close()
		return
	}
	conn.state = stateEstablished
	l.established++
	l.mu.Unlock()
}

// release makes room for the connection that closed. One that closed during
// its handshake failed it, and counts against its address.
func (l *Connections) release(conn *limitedConn) {
	now := l.clock()
	relaxed := l.relaxed()
	l.mu.Lock()
	state := conn.state
	switch state {
	case stateHandshaking:
		l.forget(conn)
	case stateEstablished:
		l.established--
		conn.state = stateGone
	}
	banned := false
	if state == stateHandshaking && !relaxed && l.failures.Check(conn.address, now) != 0 {
		banned = l.ban(conn.address, now)
	}
	var bans uint64
	if banned && now.Sub(l.reported) >= connectionLogInterval {
		bans, l.unreported, l.reported = l.unreported, 0, now
	}
	l.mu.Unlock()
	if bans != 0 {
		log.Printf("GoHost deploy: banned %s for %s after its TLS handshakes failed (%d bans since the last line)", conn.address, connectionBan, bans)
		if l.Banned != nil {
			l.Banned(conn.address, bans)
		}
	}
}

// refuse notes a refused connection, and logs at most once in each
// connectionLogInterval. The caller holds mu.
func (l *Connections) refuse(address, reason string, now time.Time) {
	l.counts.Refused++
	l.unlogged++
	if now.Sub(l.logged) < connectionLogInterval {
		return
	}
	log.Printf("GoHost deploy: refused %d connections, the last from %s because %s", l.unlogged, address, reason)
	l.unlogged, l.logged = 0, now
}

// banned reports whether address is banned at the time now. The caller holds
// mu.
func (l *Connections) banned(address string, now time.Time) bool {
	until, ok := l.bans[address]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(l.bans, address)
		return false
	}
	return true
}

// ban bans address from now for connectionBan, and reports whether it was
// not banned already. A full list forgets the bans that have ended, or
// failing that, one picked from the map's varying order. The caller holds mu.
func (l *Connections) ban(address string, now time.Time) bool {
	if l.banned(address, now) {
		return false
	}
	if len(l.bans) >= maxConnectionBans {
		l.forgetEndedBans(now)
	}
	if len(l.bans) >= maxConnectionBans {
		for banned := range l.bans {
			delete(l.bans, banned)
			break
		}
	}
	l.bans[address] = now.Add(connectionBan)
	l.counts.Bans++
	l.unreported++
	return true
}

// forgetEndedBans drops the bans that have ended. The caller holds mu.
func (l *Connections) forgetEndedBans(now time.Time) {
	for banned, until := range l.bans {
		if !now.Before(until) {
			delete(l.bans, banned)
		}
	}
}

// The states of a connection the listener gave out.
const (
	stateHandshaking = iota
	stateEstablished
	stateGone
)

// limitedConn gives up its place when it is closed.
type limitedConn struct {
	net.Conn
	listener *Connections
	address  string
	// state is read and written with the listener's mu held.
	state  int
	closed sync.Once
}

// Close closes the connection. Only the first call makes room.
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.closed.Do(func() { c.listener.release(c) })
	return err
}
