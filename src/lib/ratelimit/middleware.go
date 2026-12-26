package ratelimit

import (
	"math"
	"net/http"
	"strconv"
	"time"
)

// Middleware returns 429 with Retry-After for excess requests. Use a verified
// client identifier so clients cannot reset limits by inventing new names.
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

// ByAddress groups by peer address. Clients behind one proxy share a limit.
func ByAddress(r *http.Request) string {
	return "address " + AddressKey(r.RemoteAddr)
}
