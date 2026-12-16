package app

import (
	"bytes"
	"context"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// sendConfig sends the service's config to the host, which applies it with
// the next activation. It returns the config and whether the host now has
// one waiting to be applied. A service with no config sends an empty one, so
// that the host holds exactly what the deploy intent names.
func sendConfig(ctx context.Context, client *nodeclient.Client, dir string) ([]byte, bool, error) {
	data, _, err := config.ReadService(dir)
	if err != nil {
		return nil, false, err
	}
	var reply struct {
		Pending bool `json:"pending"`
	}
	err = client.Request(ctx, http.MethodPut, "/v1/config", "application/octet-stream", bytes.NewReader(data), &reply)
	if err != nil {
		return nil, false, err
	}
	return data, reply.Pending, nil
}

// authorize returns the request body that activates release with the config
// serviceConfig and the volume the host names: a deploy intent for the
// host's one-time value, signed with the deploy key.
func authorize(app config.App, host, nonce, release string, serviceConfig []byte) (intent.Signed, error) {
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return intent.Signed{}, exit.Failed(err)
	}
	return intent.Sign(key, intent.Intent{
		App: app.Name, Kind: app.Kind, Release: release, Config: intent.ConfigHash(serviceConfig), Nonce: nonce,
		HealthPath: app.Health.Path, HealthTimeout: app.Health.Timeout, Volume: app.Hosts[host].Volume,
	})
}
