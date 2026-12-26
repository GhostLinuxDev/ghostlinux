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

// The guard on a node that faces the public. It is fixed, and is a ceiling
// for floods and a filter for scanners: an app's own rules, such as proxyd's,
// belong behind it. Every count is kept in memory and starts again when
// GoHost restarts.
const (
	// requestLimit is how many requests one address may send in each
	// requestWindow. It is far above what a browser sends, and leaves room
	// for a service such as logd, whose producers each send from one address.
	requestLimit  = 10000
	requestWindow = time.Minute
	// allowedProbes is how many requests for scanner paths or malformed
	// paths one address may send in each probeWindow. The next one bans it.
	allowedProbes = 4
	probeWindow   = time.Minute
	// banLength is how long a banned address is refused, before its
	// connections reach TLS.
	banLength = 10 * time.Minute
	// maxBodyBytes is the largest request body that reaches an app, unless
	// its release asks for another limit. It is a ceiling, far above what an
	// app should accept, and an app or proxyd should set its own lower limit.
	maxBodyBytes = 100 << 20
	// maxBans is how many addresses are banned at once, which bounds the
	// memory a scanner with many addresses can take.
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

// appLimits are the limits the active release asked for, which SetLimits
// sets.
var appLimits atomic.Pointer[route.Limits]

// SetLimits makes limits those of every request from now on, in place of
// maxBodyBytes, ReadTimeout and WriteTimeout where it sets one. GoHost sends
// them with the address of each release it routes to, and has checked them.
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

// allowTime gives a request the time the active release asked for, to send
// its body and to be answered, in place of the server's ReadTimeout and
// WriteTimeout. Like them it covers the whole request and does not start
// again while data moves.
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

// guard refuses requests that no app should see before they reach next: a
// path that only scanners ask for gets a 404, a malformed path a 400, a body
// declared larger than the limit a 413, and an address past its limit a 429.
// A body that does not declare its size is cut off at the limit, which is
// maxBodyBytes unless the active release asked for another. An address that
// keeps probing is banned, and its connections are then closed before TLS.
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

// scannerNames are path segments, anywhere in a path, that name files a
// server should never serve.
var scannerNames = []string{".git", ".svn", ".hg", ".aws", ".ssh", ".htaccess", ".htpasswd", ".ds_store"}

// scannerRoots are first path segments that scanners try, for software no
// GoHost app is.
var scannerRoots = []string{"wp-admin", "wp-content", "wp-includes", "phpmyadmin", "cgi-bin", "actuator", "server-status"}

// probe returns the status for a request to path, which is already decoded
// once, that only a scanner or an attack would send: 400 for a malformed path
// and 404 for a scanner path. It returns 0 for a path to pass on.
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

// countProbe counts a probe from address, and bans the address when it has
// sent too many.
func countProbe(address string, now time.Time) {
	if probes.Check(address, now) == 0 {
		return
	}
	bans.add(address, now)
	reportBan(address, now)
}

// reportBan logs and sends an event about a ban, at most once a minute for
// the whole node, counting the bans since the last.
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

// add bans address from now for banLength. A full list forgets the bans that
// have ended, or failing that, one picked from the map's varying order.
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
