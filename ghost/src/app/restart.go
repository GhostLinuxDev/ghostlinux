package app

import (
	"fmt"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// Restart hosts sequentially and verify the same release after each boot.
func runRestart(app config.App, options hosts.Options) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("run ghost restart from the folder of the node's app, not of a %s", app.What()))
	}
	names, err := options.Targets(app)
	if err != nil {
		return err
	}
	return hosts.Run(names, options.JSON, func(host string) (report.Restart, error) {
		return restartHost(app, host, options)
	})
}

// restartHost restarts one host and waits for it to come back.
func restartHost(app config.App, host string, options hosts.Options) (report.Restart, error) {
	result := report.Restart{Host: host}
	var before nodeclient.Status
	client, ctx, cleanup, err := options.OpenApp(app, host, &before)
	if err != nil {
		return result, err
	}
	defer cleanup()
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return result, exit.Failed(err)
	}
	statement, err := intent.SignRestart(key, intent.Restart{Nonce: before.Nonce})
	if err != nil {
		return result, err
	}
	if !options.JSON {
		fmt.Printf("%s: restarting.\n", host)
	}
	// Measure from the request because the node may reboot immediately.
	sent := time.Now()
	err = client.RequestJSON(ctx, http.MethodPost, "/v1/system/restart", statement, nil)
	if err != nil {
		return result, err
	}
	agreed := time.Now()
	after, err := client.WaitForRestart(ctx, sent, nodeclient.RestartPoll)
	if err != nil {
		return result, exit.Timeout(fmt.Errorf("the node agreed to restart, but did not come back within %s: %w", options.Timeout, err))
	}
	result.Times = nodeclient.MeasureRestart(time.Since(agreed), after)
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted, but runs release %s where it ran %s: %s",
			report.OrNone(after.Current), report.OrNone(before.Current), after.StartupError)
	}
	return result, nil
}
