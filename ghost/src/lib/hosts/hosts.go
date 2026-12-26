// Package hosts selects and connects to the nodes a command acts on.
package hosts

import (
	"context"
	"fmt"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

// Options say which hosts a command acts on and how it talks to them.
type Options struct {
	// Host selects one host. Empty selects all non-manual hosts.
	Host string
	// JSON asks for what the command reports as JSON.
	JSON bool
	// Verbose asks for each request to a node to be printed.
	Verbose bool
	// Timeout is how long the command waits for the nodes.
	Timeout time.Duration
}

// Targets checks the host selection and timeout before a command builds or downloads anything.
func (o Options) Targets(app config.App) ([]string, error) {
	names, err := app.Targets(o.Host)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		return nil, exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	return names, nil
}

// Open sets a per-host deadline. Defer cleanup until all requests finish.
func (o Options) Open(app config.App, host string) (*nodeclient.Client, context.Context, func(), error) {
	client, err := nodeclient.New(app, host, o.Verbose)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	return client, ctx, func() {
		cancel()
		client.Close()
	}, nil
}

// OpenApp checks app identity and keeps the initial status for error reporting.
func (o Options) OpenApp(app config.App, host string, before *nodeclient.Status) (*nodeclient.Client, context.Context, func(), error) {
	client, ctx, cleanup, err := o.Open(app, host)
	if err != nil {
		return nil, nil, nil, err
	}
	*before, err = client.AppStatus(ctx)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	return client, ctx, cleanup, nil
}
