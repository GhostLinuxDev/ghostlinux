// Package ratelimit limits how many requests each client may make in a
// window of time. A Limiter counts in memory, so each process keeps its own
// counts and they start again when it restarts.
package ratelimit

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxTrackedClients = 4096
	// evictionSample is how many tracked clients are compared to make room
	// for a new one.
	evictionSample = 16
)

// Limiter allows each client a number of requests in each window. Every
// client's count starts again when the window ends.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	reset  time.Time
	counts map[string]int
}

// New returns a Limiter that allows each client limit requests in each
// window. Both must be positive, or it allows nothing.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window}
}

// Check counts one request from client at the time now. It returns 0 when the
// request is within the limit, and otherwise how long until the client may
// try again.
func (l *Limiter) Check(client string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.reset) {
		l.reset = now.Add(l.window)
		l.counts = make(map[string]int)
	}
	count := l.counts[client]
	if count >= l.limit {
		return l.reset.Sub(now)
	}
	if count == 0 && len(l.counts) >= maxTrackedClients {
		l.evict()
	}
	l.counts[client] = count + 1
	return 0
}

// Wait returns how long client must wait for its next request at the time
// now, or 0 when one would be allowed. It counts nothing, so a caller can
// refuse a client before doing the work that Check would then count.
func (l *Limiter) Wait(client string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.reset) || l.counts[client] < l.limit {
		return 0
	}
	return l.reset.Sub(now)
}

// evict forgets one client so that a full table still admits new ones. It
// takes the least active of a few picked from the map's varying iteration
// order, so busy clients tend to stay limited. The caller holds mu.
func (l *Limiter) evict() {
	var victim string
	lowest, seen := 0, 0
	for client, count := range l.counts {
		if seen == 0 || count < lowest {
			victim, lowest = client, count
		}
		seen++
		if seen == evictionSample {
			break
		}
	}
	delete(l.counts, victim)
}

// AddressKey identifies the client at a connection's address, such as a
// request's RemoteAddr: an IPv4 address, or an IPv6 /64 network, since one
// client usually controls all of its addresses.
func AddressKey(remoteAddr string) string {
	host, _, _ := net.SplitHostPort(remoteAddr)
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		// 64 bits is always a valid IPv6 prefix length.
		network, _ := ip.Prefix(64)
		ip = network.Addr()
	}
	return ip.String()
}
