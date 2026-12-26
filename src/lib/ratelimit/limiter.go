// Package ratelimit tracks per-client requests in memory until restart.
package ratelimit

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxTrackedClients = 4096
	// Compare this many clients when choosing one to evict.
	evictionSample = 16
)

// Limiter resets per-client counts at each window boundary.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	reset  time.Time
	counts map[string]int
}

// New allows limit requests per client per window. Both must be positive.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window}
}

// Check counts a request and returns the retry delay, or zero if allowed.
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

// Wait returns the retry delay without counting a request, or zero if allowed.
func (l *Limiter) Wait(client string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.reset) || l.counts[client] < l.limit {
		return 0
	}
	return l.reset.Sub(now)
}

// Caller holds mu. Evict the least active sampled client so busy clients tend to
// stay limited.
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

// AddressKey groups by IPv4 address or IPv6 /64 because clients often control a
// whole prefix.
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
