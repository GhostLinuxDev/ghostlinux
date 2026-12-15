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
	"github.com/ghostlinuxdev/ghostlinux/src/lib/unlock"
)

// unlockAttempts is how many times ghost unlock sends its knock, which may
// be lost, before it gives up.
const unlockAttempts = 3

// unlockHost sends a host a knock, signed with the deploy key, that lets this
// machine's address reach its deploy API for duration past its deploy_from,
// and checks that the host then answers.
func unlockHost(dir string, app config.App, options deployOptions, duration time.Duration) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("%s is a %s; run ghost unlock in the folder of the node's app", app.Name, app.What()))
	}
	if options.host == "" {
		return exit.Usage(errors.New("ghost unlock needs --host: it unlocks one host at a time"))
	}
	host, target, err := resolveDeployHost(app, options.host)
	if err != nil {
		return err
	}
	secrets, err := config.SecretsDir(dir, app)
	if err != nil {
		return exit.Failed(err)
	}
	key, err := loadDeployKey(secrets)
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
	client, err := newDeployClient(dir, app, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()

	for attempt := 1; ; attempt++ {
		_, err = conn.Write(packet)
		if err != nil {
			return err
		}
		time.Sleep(500 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
		_, err = client.status(ctx)
		cancel()
		if err == nil {
			break
		}
		if attempt == unlockAttempts {
			return fmt.Errorf("sent %s an unlock, but still cannot reach it: check that the deploy key may deploy %s, and this machine's clock: %w", host, app.Name, err)
		}
		client.http.CloseIdleConnections()
	}
	if options.asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"host": host, "until": until})
	}
	fmt.Printf("%s accepts connections from this machine's address until %s.\n", host, until.Format("15:04"))
	fmt.Printf("To keep it, add the address to deploy_from in %s and run:\n  ghost enrol --host %s\n", config.FileName, host)
	return nil
}
