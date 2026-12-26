package app

// plainAddress returns where to open port 80, or "" to leave it closed.
// It is open to the public only when the node's settings ask for redirects
// to HTTPS: Let's Encrypt checks names on port 443. A node that posts its
// events to its own app at http://127.0.0.1 opens it on loopback alone, which
// no other machine can reach.
func plainAddress(redirect, local bool) string {
	switch {
	case redirect:
		return ":80"
	case local:
		return "127.0.0.1:80"
	}
	return ""
}
