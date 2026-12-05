package ratelimit

import (
	"math"
	"net/http"
	"strconv"
	"time"
)

// Middleware returns a handler that passes a request to next while its client
// is within the limit. Past the limit it answers 429 with a Retry-After header
// and never calls next. The client function names who a request counts
// against, such as ByAddress. Name a client only by something that has been
// checked: a client that can invent the name, as it can an API key nobody has
// looked up yet, gets a new limit with each one.
func (l *Limiter) Middleware(client func(*http.Request) string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		wait := l.Check(client(r), time.Now())
		if wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// ByAddress counts a request against the address it came from. Behind a
// proxy every request comes from the proxy, so they all share one limit.
func ByAddress(r *http.Request) string {
	return "address " + AddressKey(r.RemoteAddr)
}
