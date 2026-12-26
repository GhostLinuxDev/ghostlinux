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
	// Host is the one host in ghost.json to act on, in place of every host
	// not marked manual. Empty means all of those.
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

// Open gives one host its own deadline. The caller defers the returned cleanup
// until it has finished all requests to that host.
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

// OpenApp also checks the node serves this app before any change. Keep the
// initial status even on failure so deploy can report what the node returned.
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
