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

// Deploy connection counts reset at restart.
const (
	// Evict the oldest incomplete handshake so stalled clients cannot
	// monopolize the port.
	maxHandshakes = 16
	// Allow overlapping handshakes from one address during enrolment.
	maxHandshakesPerAddress = 4
	// Reserve authenticated slots separately so unauthenticated clients cannot
	// occupy them.
	maxEstablished = 32
	// Allow for multiple connections during enrolment and claiming.
	connectionsPerMinute = 20
	connectionsPerHour   = 60
	// Enrolment rejects an unverified certificate on first contact. Allow a
	// few failures before banning the address.
	allowedFailures = 5
	// handshakeTimeout is how long a client has to finish its TLS handshake.
	handshakeTimeout = 5 * time.Second
	connectionBan    = 30 * time.Minute
	// Bound memory use across many banned addresses.
	maxConnectionBans = 4096
	// Throttle refusal logs and ban reports separately.
	connectionLogInterval = time.Minute
)

// Connections enforces limits before TLS and hands only completed handshakes to
// the server.
type Connections struct {
	net.Listener
	TLS *tls.Config
	// Relaxed disables per-address limits only.
	Relaxed func() bool
	// Allowed defaults to all addresses. Reset denied connections before
	// counting them.
	Allowed func(netip.Addr) bool
	// Banned reports aggregate bans at most once per log interval.
	Banned func(address string, bans uint64)

	clock  func() time.Time
	start  sync.Once
	stop   sync.Once
	ready  chan net.Conn
	failed chan error
	done   chan struct{}

	mu sync.Mutex
	// Keep pending handshakes oldest first for eviction.
	handshaking          []*limitedConn
	handshakingByAddress map[string]int
	established          int
	perMinute, perHour   *ratelimit.Limiter
	failures             *ratelimit.Limiter
	bans                 map[string]time.Time
	unlogged, unreported uint64
	logged, reported     time.Time
}

// LimitConnections applies deploy API connection limits.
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

// Accept returns the next admitted connection after TLS completes.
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

func (l *Connections) accept() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			// Let the server retry transient errors such as descriptor
			// exhaustion.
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

// Failed or timed-out handshakes count against the address.
func (l *Connections) handshake(conn *limitedConn) {
	secured := tls.Server(conn, l.TLS)
	_ = secured.SetDeadline(l.clock().Add(handshakeTimeout))
	err := secured.Handshake()
	if err != nil {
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

func (l *Connections) relaxed() bool {
	return l.Relaxed != nil && l.Relaxed()
}

// The caller closes any older handshake displaced by admission.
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
		// Eviction during a flood may affect legitimate users. Don't count
		// it as failure.
		dropped = l.handshaking[0]
		l.forget(dropped)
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

// Close excess connections without penalizing their address.
func (l *Connections) establish(conn *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if conn.state != stateHandshaking {
		return false
	}
	l.forget(conn)
	if l.established >= maxEstablished {
		return false
	}
	conn.state = stateEstablished
	l.established++
	return true
}

// Closing during the handshake counts as a failure for that address.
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

// Caller holds mu. Throttle refusal logs.
func (l *Connections) refuse(address, reason string, now time.Time) {
	l.unlogged++
	if now.Sub(l.logged) < connectionLogInterval {
		return
	}
	log.Printf("GoHost deploy: refused %d connections, the last from %s because %s", l.unlogged, address, reason)
	l.unlogged, l.logged = 0, now
}

// Caller holds mu.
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

// Caller holds mu. Report only new bans and evict expired entries first, then an
// arbitrary one.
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
