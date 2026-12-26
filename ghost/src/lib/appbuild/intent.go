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

// WithHealth applies and validates defaults. Services must stay up for the timeout
// (10s by default, at most a minute) without a health path. Helpers use the same
// intent but never start.
func WithHealth(app config.App) (config.App, error) {
	if app.Background() {
		app.Health.Timeout = cmp.Or(app.Health.Timeout, "10s")
		timeout, err := time.ParseDuration(app.Health.Timeout)
		if err != nil || timeout <= 0 || timeout > time.Minute {
			return app, exit.Usage(fmt.Errorf("a %s's health timeout in %s must be at most 60s", app.Kind, config.FileName))
		}
		return app, nil
	}
	app.Health.Path = cmp.Or(app.Health.Path, "/health")
	app.Health.Timeout = cmp.Or(app.Health.Timeout, "15s")
	timeout, err := time.ParseDuration(app.Health.Timeout)
	if err != nil || timeout <= 0 || !strings.HasPrefix(app.Health.Path, "/") {
		return app, exit.Usage(fmt.Errorf("invalid health path or timeout in %s", config.FileName))
	}
	return app, nil
}

// SendConfig stages config for activation and reports whether it is pending. Send
// an explicit empty config when absent to match the signed intent.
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

// Authorize signs an activation intent binding the host's nonce and volume to the
// release and config.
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
