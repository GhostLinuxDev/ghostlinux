package app

import (
	"net"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

func TestUnlock(t *testing.T) {
	n := enrolledNode(t)
	helper := n.app
	helper.Kind = config.KindHelper
	err := runUnlock(helper, n.options, time.Minute)
	if exit.Code(err) != exit.CodeUsage {
		t.Errorf("unlock from a helper's folder: %v", err)
	}
	every := n.options
	every.Host = ""
	err = runUnlock(n.app, every, time.Minute)
	if exit.Code(err) != exit.CodeUsage {
		t.Errorf("unlock with no host named: %v", err)
	}
	err = runUnlock(n.app, n.options, time.Second)
	if exit.Code(err) != exit.CodeUsage {
		t.Errorf("unlock for a second: %v", err)
	}

	// The knock goes to the host's address over UDP; the node itself is on
	// a pipe.
	knocks, err := net.ListenPacket("udp", "127.0.0.1:0")
	testutil.NoError(t, err)
	defer knocks.Close()
	app := n.app
	app.Hosts = map[string]config.Host{"test": {Address: knocks.LocalAddr().String()}}
	err = runUnlock(app, n.options, time.Minute)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	err = knocks.SetReadDeadline(time.Now().Add(time.Second))
	testutil.NoError(t, err)
	packet := make([]byte, 2048)
	size, _, err := knocks.ReadFrom(packet)
	if err != nil || size == 0 {
		t.Fatalf("no knock reached the host: %v", err)
	}
}
