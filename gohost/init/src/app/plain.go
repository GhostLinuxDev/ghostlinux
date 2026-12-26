package app

// Only HTTPS redirects need public port 80. Local event delivery can use loopback
// alone. ACME validation uses port 443.
func plainAddress(redirect, local bool) string {
	switch {
	case redirect:
		return ":80"
	case local:
		return "127.0.0.1:80"
	}
	return ""
}
