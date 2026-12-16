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

// requestLimit is how many requests one client may send to one route of the
// deploy API in a minute and in an hour.
type requestLimit struct {
	minute, hour int
}

// The limits on the deploy API's routes. An operator's work is a few
// requests: these are ceilings for a key that is stolen or misused, and for
// a script that loops.
var (
	// limitTrust is for what changes whom the node trusts or what system it
	// runs: key lists, its identity and settings, an upgrade and a restart.
	limitTrust = requestLimit{2, 10}
	// limitDeploy is for uploads, activations, rollbacks, config and removals.
	limitDeploy = requestLimit{10, 60}
	// limitRead is for what ghost reads once in a command.
	limitRead = requestLimit{10, 60}
	// limitStatus is for the status, which ghost asks for once a second while
	// it waits for a release to start or a node to restart.
	limitStatus = requestLimit{120, 1200}
	// limitClaim is for claims, on top of the node's own count of wrong codes.
	limitClaim = requestLimit{5, 10}
)

// unlimitedRequests lifts the limits for this package's other tests, whose
// requests all come from one client. Nothing else sets it.
var unlimitedRequests bool

// limited returns next behind a limit of its own. Past it a client gets a 429
// with a Retry-After header, and next is not called. Call it on the node's
// own server, whose settings may lift the limits.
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

// requestClient names who a request counts against: the key its client
// proved it holds, for each service apart, so that a deploy of one service
// leaves room for the next. While the node waits to be claimed it takes any
// key, which a client can make at will, so a request then counts against its
// address.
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
