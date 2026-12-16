package app

import (
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
)

func init() {
	// The real round count takes a noticeable time on every open.
	passphrase.Rounds = 1000
}

// answers replaces the passphrase prompt with replies given in turn, and
// returns a count of the times ghost asked.
func answers(t *testing.T, replies ...string) *int {
	t.Helper()
	asked := new(int)
	original := passphrase.Ask
	passphrase.Ask = func(string) (string, error) {
		if *asked >= len(replies) {
			return "", passphrase.ErrNoTerminal
		}
		*asked++
		return replies[*asked-1], nil
	}
	t.Cleanup(func() { passphrase.Ask = original })
	t.Setenv(signing.Passphrase.Variable, "")
	return asked
}
