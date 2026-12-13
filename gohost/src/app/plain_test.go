package app

import "testing"

// Port 80 is closed unless the settings ask for redirects, and opens on
// loopback alone for a node that posts its events to its own app.
func TestPlainAddress(t *testing.T) {
	cases := []struct {
		redirect, local bool
		want            string
	}{
		{false, false, ""},
		{false, true, "127.0.0.1:80"},
		{true, false, ":80"},
		{true, true, ":80"},
	}
	for _, c := range cases {
		got := plainAddress(c.redirect, c.local)
		if got != c.want {
			t.Errorf("plainAddress(%v, %v) = %q, want %q", c.redirect, c.local, got, c.want)
		}
	}
}
