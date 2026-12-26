package app

import (
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
)

func runStatus(dir string, app config.App, options hosts.Options) error {
	return options.RunForStatus(app, os.Stdout, func(name string, _ bool) (nodeclient.Status, error) {
		return hostStatusOf(dir, app, name, options)
	})
}

// The caller batches JSON output across hosts.
func hostStatusOf(dir string, app config.App, host string, options hosts.Options) (nodeclient.Status, error) {
	var status nodeclient.Status
	target := app.Hosts[host]
	client, ctx, cleanup, err := options.Open(app, host)
	if err != nil {
		return status, err
	}
	defer cleanup()

	status, err = client.Inspect(ctx)
	if err != nil || options.JSON {
		return status, err
	}
	now := time.Now()
	local, err := appbuild.LocalBuild(dir, status)
	if err != nil {
		return status, err
	}
	view := report.View{Host: host, Address: target.Address, Status: status, Local: local, Peer: client.Peer, Now: now}
	if options.Verbose {
		report.PrintFullStatus(os.Stdout, view)
	} else {
		report.PrintStatus(os.Stdout, view)
	}
	return status, nil
}
