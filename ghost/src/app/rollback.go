package app

import (
	"fmt"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
)

// ghost rollback
// Selects the previous release, or the one target names, on each host in
// turn, and stops at the first host to fail.
func runRollback(dir string, app config.App, options hosts.Options, target string) error {
	return options.RunForStatus(app, os.Stdout, func(name string, multiple bool) (nodeclient.Status, error) {
		if !options.JSON && multiple {
			fmt.Printf("%s:\n", name)
		}
		status, err := rollbackHost(dir, app, name, options, target)
		if err == nil && !options.JSON {
			report.Print(status)
		}
		return status, err
	})
}

// rollbackHost rolls one host back and waits for the release to be active.
// It returns the host's status afterwards.
func rollbackHost(dir string, app config.App, host string, options hosts.Options, target string) (nodeclient.Status, error) {
	var none nodeclient.Status
	var before nodeclient.Status
	client, ctx, cleanup, err := options.OpenApp(app, host, &before)
	if err != nil {
		return none, err
	}
	defer cleanup()
	nonce := before.Nonce
	before.Nonce = ""
	switch {
	case target == "":
		target = before.Previous
		if target == "" {
			return none, fmt.Errorf("no previous release is available on %s", host)
		}
	case target == before.Previous || target == before.Current || target == before.Selected:
		// A release reported by status can also be a named bootstrap release.
	default:
		target, err = client.ResolveReleasePrefix(ctx, target)
		if err != nil {
			return none, err
		}
		if !options.JSON {
			fmt.Printf("Rolling back %s to %s\n", host, report.ShortRelease(target))
		}
	}
	if before.Current == target && before.Selected == target {
		return before, nil
	}
	app, err = appbuild.WithHealth(app)
	if err != nil {
		return none, err
	}
	// The release starts with the config in this folder, as a deploy's does.
	// A background service has none.
	var serviceConfig []byte
	if !app.Background() {
		serviceConfig, _, err = appbuild.SendConfig(ctx, client, dir)
		if err != nil {
			return none, err
		}
	}
	request, err := appbuild.Authorize(app, host, nonce, target, serviceConfig)
	if err != nil {
		return none, err
	}
	err = client.RequestJSON(ctx, http.MethodPost, "/v1/rollback", request, nil)
	if err != nil {
		return none, err
	}
	after, err := client.WaitForActivation(ctx, target)
	if err != nil {
		if err == ctx.Err() {
			return none, exit.Timeout(fmt.Errorf("waiting for rollback to %s: %w", report.ShortRelease(target), err))
		}
		return none, err
	}
	switch after.Activation.State {
	case "pending_restart":
		if !options.JSON {
			fmt.Printf("Release %s selected on %s. Restart GoHost to activate it.\n", report.ShortRelease(target), host)
		}
	case "rolled_back":
		if !options.JSON {
			report.Logs(os.Stdout, after.Logs, report.LogLines)
		}
		return none, fmt.Errorf("rollback target %s did not activate: %s", report.ShortRelease(target), after.Activation.Error)
	}
	return after, nil
}
