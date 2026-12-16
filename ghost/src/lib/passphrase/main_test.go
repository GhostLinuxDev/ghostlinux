package passphrase

import (
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

func TestMain(m *testing.M) {
	// No test asks for a passphrase on the operator's terminal.
	Ask = func(string) (string, error) { return "", ErrNoTerminal }
	testenv.Main(m)
}
