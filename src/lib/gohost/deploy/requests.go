package deploy

import (
	"crypto/ed25519"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

type requestLimit struct {
	minute, hour int
}

// Bound damage from misused keys and runaway scripts.
var (
	// Cover trust, settings, upgrade and restart operations.
	limitTrust = requestLimit{2, 10}
	// limitDeploy is for uploads, activations, rollbacks, config and removals.
	limitDeploy = requestLimit{10, 60}
	// limitRead is for what ghost reads once in a command.
	limitRead = requestLimit{10, 60}
	// Allow once-per-second activation and restart polling.
	limitStatus = requestLimit{120, 1200}
	// limitClaim is for claims, on top of the node's own count of wrong codes.
	limitClaim = requestLimit{5, 10}
)

// Tests share a client and would otherwise exhaust its quota.
var unlimitedRequests bool

// Return 429 with Retry-After unless node settings lift the route limit.
func (s *Server) limited(limit requestLimit, next http.HandlerFunc) http.HandlerFunc {
	minute := ratelimit.New(limit.minute, time.Minute)
	hour := ratelimit.New(limit.hour, time.Hour)
	return func(w http.ResponseWriter, r *http.Request) {
		if unlimitedRequests || s.Relaxed != nil && s.Relaxed() {
			next(w, r)
			return
		}
		client := s.requestClient(r)
		now := time.Now()
		// A request refused for the hour takes nothing from the minute.
		wait := hour.Wait(client, now)
		if wait == 0 {
			wait = minute.Check(client, now)
		}
		if wait == 0 {
			wait = hour.Check(client, now)
		}
		if wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			fail(w, 429, "rate_limited", "this key has sent the node too many of these requests: wait "+wait.Round(time.Second).String()+" and try again")
			return
		}
		next(w, r)
	}
}

// Count per authenticated key and service. Before claiming, count by address
// because clients can generate arbitrary keys.
func (s *Server) requestClient(r *http.Request) string {
	if s.unclaimed() || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ratelimit.ByAddress(r)
	}
	presented, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return ratelimit.ByAddress(r)
	}
	return "key " + keys.Ed25519Key(presented).Fingerprint() + " " + r.PathValue("name")
}
