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

// ghost unlock temporarily bypasses deploy_from with a signed knock and checks
// connectivity.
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
	client, err := nodeclient.New(app, host, options.Verbose)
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

const unlockAttempts = 3

// Wait for the node to process the knock before probing.
var unlockWait = 500 * time.Millisecond
