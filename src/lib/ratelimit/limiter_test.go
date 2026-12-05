package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestRateLimitFullTable(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Now()
	address := func(i int) string {
		return fmt.Sprintf("10.%d.%d.%d:1000", i>>16&255, i>>8&255, i&255)
	}
	const busy = "192.0.2.1:1000"
	for range l.limit {
		wait := l.Check(busy, now)
		if wait != 0 {
			t.Fatalf("busy client limited early, wait %s", wait)
		}
	}
	// Several times more clients than the table holds.
	for i := range 3 * maxTrackedClients {
		wait := l.Check(address(i), now)
		if wait != 0 {
			t.Fatalf("new client %d was rejected, wait %s", i, wait)
		}
	}
	if len(l.counts) != maxTrackedClients {
		t.Fatalf("tracking %d clients, want %d", len(l.counts), maxTrackedClients)
	}
	if l.Check(busy, now) == 0 {
		t.Fatal("busy client lost its limit")
	}
	// A client admitted to a full table is still limited.
	const late = "198.51.100.1:1000"
	first, second, third := l.Check(late, now), l.Check(late, now), l.Check(late, now)
	if first != 0 || second != 0 || third != time.Minute {
		t.Fatalf("late client waits: %s, %s, %s", first, second, third)
	}
}

func TestAddressKey(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		same                bool
	}{
		{"IPv4 ports", "192.0.2.1:1000", "192.0.2.1:2000", true},
		{"IPv4 addresses", "192.0.2.1:1000", "192.0.2.2:1000", false},
		{"IPv4 mapped in IPv6", "192.0.2.1:1000", "[::ffff:192.0.2.1]:1000", true},
		{"IPv4 mapped neighbours", "[::ffff:192.0.2.1]:1000", "[::ffff:192.0.2.2]:1000", false},
		{"same IPv6 network", "[2001:db8:1:2::1]:1000", "[2001:db8:1:2:ffff:ffff:ffff:ffff]:1000", true},
		{"other IPv6 network", "[2001:db8:1:2::1]:1000", "[2001:db8:1:3::1]:1000", false},
		{"IPv6 zone", "[fe80::1%en0]:1000", "[fe80::2%en1]:1000", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			first, second := AddressKey(test.first), AddressKey(test.second)
			if (first == second) != test.same {
				t.Fatalf("keys %s and %s, want same %t", first, second, test.same)
			}
		})
	}
}
