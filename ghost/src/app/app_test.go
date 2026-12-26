package app

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

func TestMain(m *testing.M) {
	// The real round count takes a noticeable time on every open, and the
	// fake nodes activate and take a knock at once. They restart at once
	// too, but ghost knows a restart by an uptime shorter than the time since
	// it asked, which a node must be down for longer than a TLS handshake
	// takes to show, so they pause a little first.
	passphrase.Rounds = 1000
	nodeclient.ActivationPoll = time.Millisecond
	unlockWait = time.Millisecond
	hostapi.RestartDelay = 50 * time.Millisecond
	// No test asks for a passphrase on the operator's terminal, reaches a
	// host but a fake node on this machine, or fetches from GitHub.
	passphrase.Ask = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	nodeclient.Dial = func(_ context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected test connection to %s %s", network, address)
	}
	nodeclient.RestartPoll = time.Millisecond
	projectReleases = githubtest.New()
	testenv.Main(m)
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

func TestPositionalArguments(t *testing.T) {
	for _, command := range []string{"deploy prod --json", "deploy --json prod", "deploy prod --host prod --json"} {
		line, err := readOptions("deploy", strings.Fields(command))
		if err != nil || line.hosts.Host != "prod" || !line.hosts.JSON {
			t.Errorf("%s gave %+v, %v", command, line.hosts, err)
		}
	}
	for _, command := range []string{"keys add --label ci key", "keys --label ci add key"} {
		line, err := readOptions("keys", strings.Fields(command))
		if err != nil || line.subcommand != "add" || line.keyList.label != "ci" || !slices.Equal(line.arguments, []string{"key"}) {
			t.Errorf("%s gave %+v, %v", command, line, err)
		}
	}
	for _, command := range []string{"deploy prod --host staging", "deploy prod staging", "status prod", "init extra"} {
		args := strings.Fields(command)
		_, err := readOptions(args[0], args)
		if exit.Code(err) != exit.CodeUsage {
			t.Errorf("%s should fail with a usage error, got %v", command, err)
		}
	}
}
