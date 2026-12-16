package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// removeService stops a background service on a host and deletes its
// releases. The host needs a deploy intent, signed with the release signing
// key, that names the service and asks for its removal.
func removeService(app config.App, options deployOptions) error {
	if !app.Background() {
		return exit.Usage(fmt.Errorf("ghost remove is for background services and helpers; %s is the node's app", app.Name))
	}
	// Removing deletes a service's releases, so it never acts on every host.
	if options.host == "" {
		return exit.Usage(fmt.Errorf("ghost remove needs --host: it removes the service from one host at a time"))
	}
	host := options.host
	target, err := app.Host(host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	client, err := nodeclient.New(app, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()

	status, err := client.Status(ctx)
	if err != nil {
		return err
	}
	err = nodeclient.ServesApp(host, status.App, app.Name)
	if err != nil {
		return err
	}
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return exit.Failed(err)
	}
	signed, err := intent.Sign(key, intent.Intent{
		App: app.Name, Kind: app.Kind, Remove: true, Config: intent.ConfigHash(nil), Nonce: status.Nonce,
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	// The service's routes are /v1/services/{name}, so this is its root.
	err = client.Request(ctx, http.MethodDelete, "/v1", "application/json", bytes.NewReader(body), nil)
	if err != nil {
		return err
	}
	if options.asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"host": host, "service": app.Name, "removed": true})
	}
	if app.Kind == config.KindHelper {
		// A helper is no process, so there was nothing to stop.
		fmt.Printf("%s: removed the helper %s and deleted its releases\n", host, app.Name)
		return nil
	}
	fmt.Printf("%s: stopped %s and deleted its releases\n", host, app.Name)
	return nil
}
