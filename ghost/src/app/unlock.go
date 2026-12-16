package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/unlock"
)

// ghost unlock
// Sends a host a knock, signed with the deploy key, that lets this machine's
// address reach its deploy API for duration past its deploy_from, and checks
// that the host then answers.
func runUnlock(app config.App, options hosts.Options, duration time.Duration) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("%s is a %s; run ghost unlock in the folder of the node's app", app.Name, app.What()))
	}
	if options.Host == "" {
		return exit.Usage(errors.New("ghost unlock needs --host: it unlocks one host at a time"))
	}
	host := options.Host
	target, err := app.Host(host)
	if err != nil {
		return err
	}
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return exit.Failed(err)
	}
	packet, err := unlock.Make(key, app.Name, duration, time.Now())
	if err != nil {
		return exit.Usage(fmt.Errorf("--for: %w", err))
	}
	until := time.Now().Add(duration)
	conn, err := net.Dial("udp", target.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	client, err := nodeclient.New(app, host, target.Address, options.Verbose)
	if err != nil {
		return err
	}
	defer client.Close()

	for attempt := 1; ; attempt++ {
		_, err = conn.Write(packet)
		if err != nil {
			return err
		}
		time.Sleep(unlockWait)
		ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
		_, err = client.Status(ctx)
		cancel()
		if err == nil {
			break
		}
		if attempt == unlockAttempts {
			return fmt.Errorf("sent %s an unlock, but still cannot reach it: check that the deploy key may deploy %s, and this machine's clock: %w", host, app.Name, err)
		}
		client.Close()
	}
	if options.JSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"host": host, "until": until})
	}
	fmt.Printf("%s accepts connections from this machine's address until %s.\n", host, until.Format("15:04"))
	fmt.Printf("To keep it, add the address to deploy_from in %s and run:\n  ghost enrol --host %s\n", config.FileName, host)
	return nil
}

// unlockAttempts is how many times ghost unlock sends its knock, which may
// be lost, before it gives up.
const unlockAttempts = 3

// unlockWait is how long ghost unlock gives a host to take its knock before
// it checks that the host answers. Tests shorten it.
var unlockWait = 500 * time.Millisecond
