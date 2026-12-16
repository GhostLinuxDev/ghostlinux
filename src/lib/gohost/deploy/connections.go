package deploy

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/netip"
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
	// ghost enrol opens three connections to a new node in quick succession,
	// and the node may not yet have seen the first two end when the third
	// arrives, so one address may hold a few.
	maxHandshakesPerAddress = 4
	// maxEstablished is how many connections may be open once a client has
	// proved it holds an accepted key. They are counted apart from the
	// handshakes, so that no client without a key can take their places.
	maxEstablished = 32
	// connectionsPerMinute and connectionsPerHour are how many connections
	// one address may open. ghost enrol opens up to four for a new node, and
	// claiming one takes it two or three times.
	connectionsPerMinute = 20
	connectionsPerHour   = 60
	// allowedFailures is how many handshakes from one address may fail in
	// each connectionBan. The next one bans the address for that long, and
	// its connections are then closed before TLS. ghost itself ends one
	// handshake each time it enrols a node whose certificate it cannot check
	// yet, so an operator needs a few.
	allowedFailures = 5
	// handshakeTimeout is how long a client has to finish its TLS handshake.
	handshakeTimeout = 5 * time.Second
	connectionBan    = 30 * time.Minute
	// maxConnectionBans is how many addresses are banned at once, which
	// bounds the memory a scanner with many addresses can take.
	maxConnectionBans = 4096
	// connectionLogInterval is the least time between log lines about
	// refused connections, and between reports of bans.
	connectionLogInterval = time.Minute
)

// Connections is a listener for the deploy API that limits the connections
// it gives out. A connection past a limit is accepted and closed at once,
// before any TLS handshake. It makes the handshakes itself, so that it knows
// which clients proved they hold an accepted key, and gives a server the
// connections that finished theirs.
type Connections struct {
	net.Listener
	// TLS is the config of the handshakes, and ErrorLog takes a line for each
	// that fails, as Go's server writes them.
	TLS      *tls.Config
	ErrorLog *log.Logger
	// Relaxed reports whether the node's settings lift the limits on each
	// address, as the checks' do. The limits on the whole port stay.
	Relaxed func() bool
	// Allowed reports whether an address may connect at all. A connection
	// from one it refuses is reset before anything else is done with it, and
	// counts against nothing. With none, every address may.
	Allowed func(netip.Addr) bool
	// Banned is told of a ban and how many there were since it was last
	// told, at most once in each connectionLogInterval.
	Banned func(address string, bans uint64)

	clock func() time.Time
	// ready carries the connections that finished their handshake to Accept,
	// failed the error that ended the listener, and done is closed with it.
	start  sync.Once
	stop   sync.Once
	ready  chan net.Conn
	failed chan error
	done   chan struct{}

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
	// Refused counts connections closed before TLS: from an address not in
	// deploy_from, from a banned one, or from one that opened or held too
	// many.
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
		ready:                make(chan net.Conn),
		failed:               make(chan error),
		done:                 make(chan struct{}),
		handshakingByAddress: map[string]int{},
		perMinute:            ratelimit.New(connectionsPerMinute, time.Minute),
		perHour:              ratelimit.New(connectionsPerHour, time.Hour),
		failures:             ratelimit.New(allowedFailures, connectionBan),
		bans:                 map[string]time.Time{},
	}
}

// Accept waits for the next connection that is within the limits and has
// finished its TLS handshake.
func (l *Connections) Accept() (net.Conn, error) {
	l.start.Do(func() { go l.accept() })
	select {
	case conn := <-l.ready:
		return conn, nil
	case err := <-l.failed:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close closes the listener, and the handshakes in progress then end.
func (l *Connections) Close() error {
	l.stop.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// accept takes connections from the port until it closes, and starts the
// handshake of each that is within the limits.
func (l *Connections) accept() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			// The server asks again after an error that may pass, such as
			// too many open files.
			select {
			case l.failed <- err:
			case <-l.done:
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// An IPv4 address, or an IPv6 /64, as for the request limits.
		address := ratelimit.AddressKey(conn.RemoteAddr().String())
		if !l.allowed(conn) {
			l.mu.Lock()
			l.refuse(address, "its address is not in deploy_from", l.clock())
			l.mu.Unlock()
			if tcp, ok := conn.(*net.TCPConn); ok {
				// Reset, not close, as for a port with nothing behind it.
				_ = tcp.SetLinger(0)
			}
			_ = conn.Close()
			continue
		}
		limited, dropped := l.admit(conn, address)
		if dropped != nil {
			// Its handshake fails, and it is then closed.
			_ = dropped.Conn.Close()
		}
		if limited == nil {
			_ = conn.Close()
			continue
		}
		go l.handshake(limited)
	}
}

// allowed reports whether conn comes from an address that may connect.
func (l *Connections) allowed(conn net.Conn) bool {
	if l.Allowed == nil {
		return true
	}
	remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	return l.Allowed(remote.Addr())
}

// handshake makes the TLS handshake of conn and gives it to Accept. A
// handshake that fails or takes too long closes the connection, which counts
// against its address.
func (l *Connections) handshake(conn *limitedConn) {
	secured := tls.Server(conn, l.TLS)
	_ = secured.SetDeadline(l.clock().Add(handshakeTimeout))
	err := secured.Handshake()
	if err != nil {
		if l.ErrorLog != nil {
			l.ErrorLog.Printf("http: TLS handshake error from %s: %v", conn.RemoteAddr(), err)
		}
		_ = secured.Close()
		return
	}
	_ = secured.SetDeadline(time.Time{})
	if !l.establish(conn) {
		_ = secured.Close()
		return
	}
	select {
	case l.ready <- secured:
	case <-l.done:
		_ = secured.Close()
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
// done, and reports whether there was room for it. The caller closes one
// there was no room for, which counts nothing against its address.
func (l *Connections) establish(conn *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if conn.state != stateHandshaking {
		return false
	}
	l.forget(conn)
	if l.established >= maxEstablished {
		l.counts.Dropped++
		return false
	}
	conn.state = stateEstablished
	l.established++
	return true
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
