package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// ghost restart
// Restarts each host in turn, waits for it to come back running the release
// it ran, and says how long it took. It stops at the first host that fails.
func runRestart(app config.App, options hosts.Options) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("run ghost restart from the folder of the node's app, not of a %s", app.What()))
	}
	names, err := app.Targets(options.Host)
	if err != nil {
		return err
	}
	if options.Timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	var results []restartResult
	var restartErr error
	for _, host := range names {
		result, err := restartHost(app, host, options)
		if err != nil {
			restartErr = fmt.Errorf("%s: %w", host, err)
			break
		}
		results = append(results, result)
		if !options.JSON {
			fmt.Printf("%s: %s.\n", host, result.Times)
		}
	}
	if options.JSON && len(results) != 0 {
		err := json.NewEncoder(os.Stdout).Encode(results)
		if err != nil {
			return err
		}
	}
	return restartErr
}

// restartResult is what ghost restart reports for one host.
type restartResult struct {
	Host  string                  `json:"host"`
	Times nodeclient.RestartTimes `json:"times"`
}

// restartPoll is how often ghost asks a restarting node for its status,
// each time on a new connection, of which the node allows one address a few
// in a minute. The first question waits twice as long.
var restartPoll = time.Second

// restartHost restarts one host and waits for it to come back.
func restartHost(app config.App, host string, options hosts.Options) (restartResult, error) {
	result := restartResult{Host: host}
	client, err := nodeclient.New(app, host, app.Hosts[host].Address, options.Verbose)
	if err != nil {
		return result, err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()
	before, err := client.Status(ctx)
	if err != nil {
		return result, err
	}
	err = nodeclient.ServesApp(host, before.App, app.Name)
	if err != nil {
		return result, err
	}
	key, err := signing.Load(app.Secrets)
	if err != nil {
		return result, exit.Failed(err)
	}
	statement, err := intent.SignRestart(key, intent.Restart{Nonce: before.Nonce})
	if err != nil {
		return result, err
	}
	body, err := json.Marshal(statement)
	if err != nil {
		return result, err
	}
	if !options.JSON {
		fmt.Printf("%s: restarting.\n", host)
	}
	// Any boot after the request was sent is the restart, however soon the
	// node restarts after it answers.
	sent := time.Now()
	err = client.Request(ctx, http.MethodPost, "/v1/system/restart", "application/json", bytes.NewReader(body), nil)
	if err != nil {
		return result, err
	}
	agreed := time.Now()
	after, err := client.WaitForRestart(ctx, sent, restartPoll)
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
