package server

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// identify finds the token a request signs in with. signedIn is false when
// it sends no Authorization header. When it sends a wrong token, or its
// client has got too many wrong, identify answers the request itself and
// returns ok false.
func identify(w http.ResponseWriter, r *http.Request) (token tokens.Token, signedIn, ok bool) {
	if r.Header.Get("Authorization") == "" {
		return token, false, true
	}
	client := clientKey(r)
	now := time.Now()
	wait := failedLogins.Wait(client, now)
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		http.Error(w, "too many failed logins", http.StatusTooManyRequests)
		return token, false, false
	}
	// Git sends the token, which tokens.New made from 256 random bits, where
	// HTTP Basic has a password.
	_, secret, found := r.BasicAuth()
	if found {
		token, found = tokens.Find(accounts, secret, now)
	}
	if !found {
		failedLogins.Check(client, now)
		challenge(w)
		return token, false, false
	}
	noteToken(r, token.Name)
	return token, true, true
}

// challenge asks the client for a token. Git then asks its credential
// helper, or the user, for a username and password.
func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="ghostgit", charset="UTF-8"`)
	http.Error(w, "a token is needed", http.StatusUnauthorized)
}

// clientKey names the client a request came from. GoHost's proxy, the only
// thing that reaches the app's loopback port, sets X-Forwarded-For to the
// client's address and drops any the client sent.
func clientKey(r *http.Request) string {
	remote := r.RemoteAddr
	host, _, _ := net.SplitHostPort(remote)
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.IsLoopback() {
		forwarded := r.Header.Get("X-Forwarded-For")
		if forwarded != "" {
			parts := strings.Split(forwarded, ",")
			remote = net.JoinHostPort(strings.TrimSpace(parts[len(parts)-1]), "0")
		}
	}
	return ratelimit.AddressKey(remote)
}
