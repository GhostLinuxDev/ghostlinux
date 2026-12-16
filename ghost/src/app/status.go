package app

import (
	"context"

	"encoding/json"
	"fmt"

	"net/http"
	"os"
	"path/filepath"
	"sort"

	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
)

// ghost status
// Shows the status of each host in turn, and stops at the first it cannot
// read.
func runStatus(dir string, app config.App, options hosts.Options) error {
	names, err := app.Targets(options.Host)
	if err != nil {
		return err
	}
	if options.Timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	var results []report.HostStatus
	var statusErr error
	for _, name := range names {
		status, err := hostStatusOf(dir, app, name, options)
		if err != nil {
			statusErr = err
			if len(names) > 1 {
				statusErr = fmt.Errorf("%s: %w", name, err)
			}
			break
		}
		results = append(results, report.HostStatus{Host: name, Status: status})
	}
	if options.JSON && len(results) != 0 {
		var output any = results
		if options.Host != "" {
			output = results[0].Status
		}
		err = json.NewEncoder(os.Stdout).Encode(output)
		if err != nil {
			return err
		}
	}
	return statusErr
}

// hostStatusOf reads one host's status, and prints it unless the output is
// JSON, which the caller prints for every host together.
func hostStatusOf(dir string, app config.App, host string, options hosts.Options) (nodeclient.Status, error) {
	var status nodeclient.Status
	target := app.Hosts[host]
	client, err := nodeclient.New(app, host, target.Address, options.Verbose)
	if err != nil {
		return status, err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()

	err = client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return status, err
	}
	err = nodeclient.ServesApp(host, status.App, app.Name)
	if err != nil {
		return status, err
	}
	status.Nonce = ""
	status.Releases, err = releaseIDs(ctx, client)
	if err != nil {
		return status, err
	}
	now := time.Now()
	if client.Peer != nil {
		status.CertificateExpires = &client.Peer.NotAfter
	}
	if options.JSON {
		return status, nil
	}
	local, err := localBuild(dir, status)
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

// releaseIDs returns the IDs of the releases the host keeps, sorted.
func releaseIDs(ctx context.Context, client *nodeclient.Client) ([]string, error) {
	var list struct {
		Releases []struct {
			ID string `json:"id"`
		} `json:"releases"`
	}
	err := client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &list)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list.Releases))
	for _, release := range list.Releases {
		ids = append(ids, release.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

// localBuild returns the ID on the node whose status is given of the
// release in the app's bin folder, or "" when there is none.
func localBuild(dir string, status nodeclient.Status) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "bin", "manifest.json"))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var manifest appbuild.Manifest
	err = json.Unmarshal(data, &manifest)
	if err != nil {
		return "", fmt.Errorf("read local release manifest: %w", err)
	}
	return manifest.IDOn(status), nil
}
