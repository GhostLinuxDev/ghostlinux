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
	// Use fewer rounds for tests. A fake restart must outlast a TLS handshake
	// so ghost can detect it from uptime.
	passphrase.Rounds = 1000
	nodeclient.ActivationPoll = time.Millisecond
	unlockWait = time.Millisecond
	hostapi.RestartDelay = 50 * time.Millisecond
	// Keep tests off the real terminal and network.
	passphrase.Ask = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	nodeclient.Dial = func(_ context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected test connection to %s %s", network, address)
	}
	nodeclient.RestartPoll = time.Millisecond
	projectReleases = githubtest.New()
	testenv.Main(m)
}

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
