package systemrelease

import (
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

func TestMain(m *testing.M) {
	// No test asks for a passphrase on the operator's terminal.
	passphrase.Ask = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	testenv.Main(m)
}
