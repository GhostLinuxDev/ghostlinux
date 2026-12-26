package server

import (
	"log"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// The public guard caps floods and filters probes before app-specific rules.
// Counters reset on restart.
const (
	// Leave room for high-volume producers sharing one address.
	requestLimit  = 10000
	requestWindow = time.Minute
	// Ban an address on the first probe over this window's allowance.
	allowedProbes = 4
	probeWindow   = time.Minute
	// Reject banned addresses before TLS.
	banLength = 10 * time.Minute
	// Releases can override the default body ceiling. Apps should enforce
	// their own lower limits.
	maxBodyBytes = 100 << 20
	// Bound memory use across many source addresses.
	maxBans = 4096
)

var (
	requests  = ratelimit.New(requestLimit, requestWindow)
	probes    = ratelimit.New(allowedProbes, probeWindow)
	bans      = &banList{until: map[string]time.Time{}}
	banEvents = ratelimit.New(1, time.Minute)
	// unreportedBans counts bans since the last event about them.
	unreportedBans atomic.Int64
)

var appLimits atomic.Pointer[route.Limits]

// SetLimits applies validated release overrides to subsequent requests.
func SetLimits(limits route.Limits) {
	appLimits.Store(&limits)
}

// bodyLimit is the largest request body that reaches the app now.
func bodyLimit() int64 {
	limits := appLimits.Load()
	if limits == nil || limits.MaxRequestBytes <= 0 {
		return maxBodyBytes
	}
	return limits.MaxRequestBytes
}

// The override covers the whole transfer. Progress never resets deadlines.
func allowTime(w http.ResponseWriter) {
	limits := appLimits.Load()
	if limits == nil || limits.RequestTimeout <= 0 {
		return
	}
	deadline := time.Now().Add(limits.RequestTimeout)
	controller := http.NewResponseController(w)
	err := controller.SetReadDeadline(deadline)
	if err == nil {
		err = controller.SetWriteDeadline(deadline)
	}
	if err != nil {
		log.Printf("Proxy HTTPS: the request keeps the usual time limits: %v", err)
	}
}

// Reject scanner paths, malformed requests, oversized bodies and excess traffic
// before forwarding. Cap unknown-length bodies while reading and block repeat
// probes before TLS.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An IPv4 address, or an IPv6 /64, as for the connection limits.
		address := ratelimit.AddressKey(r.RemoteAddr)
		now := time.Now()
		if bans.has(address, now) {
			// A connection opened before the ban ends with this response.
			w.Header().Set("Connection", "close")
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		status := probe(r.URL.Path)
		if status != 0 {
			countProbe(address, now)
			http.Error(w, http.StatusText(status), status)
			return
		}
		wait := requests.Check(address, now)
		if wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
		maxBody := bodyLimit()
		if r.ContentLength > maxBody {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		allowTime(w)
		next.ServeHTTP(w, r)
	})
}

// Match scanner names in any path segment.
var scannerNames = []string{".git", ".svn", ".hg", ".aws", ".ssh", ".htaccess", ".htpasswd", ".ds_store"}

// Match these scanner targets only at the path root.
var scannerRoots = []string{"wp-admin", "wp-content", "wp-includes", "phpmyadmin", "cgi-bin", "actuator", "server-status"}

// For a once-decoded path, return 400 for malformed input, 404 for probes or zero
// to forward.
func probe(path string) int {
	if strings.ContainsAny(path, "\x00\\") {
		return http.StatusBadRequest
	}
	lower := strings.ToLower(path)
	// After one decoding, these are left only by encoding twice.
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, encoded) {
			return http.StatusBadRequest
		}
	}
	i := -1
	for segment := range strings.SplitSeq(lower, "/") {
		i++
		if segment == "." || segment == ".." {
			return http.StatusBadRequest
		}
		if strings.HasPrefix(segment, ".env") || strings.HasSuffix(segment, ".php") || slices.Contains(scannerNames, segment) {
			return http.StatusNotFound
		}
		if i == 1 && slices.Contains(scannerRoots, segment) {
			return http.StatusNotFound
		}
	}
	return 0
}

func countProbe(address string, now time.Time) {
	if probes.Check(address, now) == 0 {
		return
	}
	bans.add(address, now)
	reportBan(address, now)
}

// Aggregate bans into at most one event per node per minute.
func reportBan(address string, now time.Time) {
	unreportedBans.Add(1)
	if banEvents.Check("", now) != 0 {
		return
	}
	count := unreportedBans.Swap(0)
	log.Printf("Proxy HTTPS: banned %s for %s after it probed for scanner paths (%d bans since the last line)", address, banLength, count)
	sendEvent(events.Event{
		Level:      events.LevelWarn,
		Event:      "gohost.address_banned",
		Message:    "Banned an address that probed for scanner paths",
		Attributes: events.Attributes(map[string]any{"remote": address, "bans": count, "ban_minutes": int(banLength.Minutes())}),
	})
}

// banList holds the addresses that are refused, and until when.
type banList struct {
	mu    sync.Mutex
	until map[string]time.Time
}

// When full, evict expired bans first, then an arbitrary entry.
func (b *banList) add(address string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.until) >= maxBans {
		for banned, until := range b.until {
			if !now.Before(until) {
				delete(b.until, banned)
			}
		}
	}
	if len(b.until) >= maxBans {
		for banned := range b.until {
			delete(b.until, banned)
			break
		}
	}
	b.until[address] = now.Add(banLength)
}

// has reports whether address is banned at the time now.
func (b *banList) has(address string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	until, ok := b.until[address]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(b.until, address)
		return false
	}
	return true
}
