package appbuild

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// WithHealth fills in the default health check and checks it. A background
// service has no path, and its timeout is how long it must stay up after it
// starts, 10s unless ghost.json says otherwise, up to a minute. A helper's
// intent has the same form, though it never runs.
func WithHealth(app config.App) (config.App, error) {
	if app.Background() {
		app.Health.Timeout = cmp.Or(app.Health.Timeout, "10s")
		timeout, err := time.ParseDuration(app.Health.Timeout)
		if err != nil || timeout <= 0 || timeout > time.Minute {
			return app, exit.Usage(fmt.Errorf("a %s's health timeout in %s must be at most 60s", app.Kind, config.FileName))
		}
		return app, nil
	}
	if app.Health.Path == "" {
		app.Health.Path = "/health"
	}
	if app.Health.Timeout == "" {
		app.Health.Timeout = "15s"
	}
	timeout, err := time.ParseDuration(app.Health.Timeout)
	if err != nil || timeout <= 0 || !strings.HasPrefix(app.Health.Path, "/") {
		return app, exit.Usage(fmt.Errorf("invalid health path or timeout in %s", config.FileName))
	}
	return app, nil
}

// SendConfig sends the service's config to the host, which applies it with
// the next activation. It returns the config and whether the host now has
// one waiting to be applied. A service with no config sends an empty one, so
// that the host holds exactly what the deploy intent names.
func SendConfig(ctx context.Context, client *nodeclient.Client, dir string) ([]byte, bool, error) {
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

// Authorize returns the request body that activates release with the config
// serviceConfig and the volume the host names: a deploy intent for the
// host's one-time value, signed with the deploy key.
func Authorize(app config.App, host, nonce, release string, serviceConfig []byte) (intent.Signed, error) {
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return intent.Signed{}, exit.Failed(err)
	}
	return intent.Sign(key, intent.Intent{
		App: app.Name, Kind: app.Kind, Release: release, Config: intent.ConfigHash(serviceConfig), Nonce: nonce,
		HealthPath: app.Health.Path, HealthTimeout: app.Health.Timeout, Volume: app.Hosts[host].Volume,
	})
}
