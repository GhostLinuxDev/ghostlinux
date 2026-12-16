package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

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
	names, err := app.Targets(options.Host)
	if err != nil {
		return err
	}
	if options.Timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	var results []report.HostStatus
	var rollbackErr error
	for _, name := range names {
		if !options.JSON && len(names) > 1 {
			fmt.Printf("%s:\n", name)
		}
		status, err := rollbackHost(dir, app, name, options, target)
		if err != nil {
			rollbackErr = err
			if len(names) > 1 {
				rollbackErr = fmt.Errorf("%s: %w", name, err)
			}
			break
		}
		results = append(results, report.HostStatus{Host: name, Status: status})
		if !options.JSON {
			err = report.Print(status, false)
			if err != nil {
				return err
			}
		}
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
	return rollbackErr
}

// rollbackHost rolls one host back and waits for the release to be active.
// It returns the host's status afterwards.
func rollbackHost(dir string, app config.App, host string, options hosts.Options, target string) (nodeclient.Status, error) {
	var none nodeclient.Status
	client, err := nodeclient.New(app, host, app.Hosts[host].Address, options.Verbose)
	if err != nil {
		return none, err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()

	before, err := client.Status(ctx)
	if err != nil {
		return none, err
	}
	err = nodeclient.ServesApp(host, before.App, app.Name)
	if err != nil {
		return none, err
	}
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
		target, err = resolveReleasePrefix(ctx, client, target)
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
	body, err := json.Marshal(request)
	if err != nil {
		return none, err
	}
	err = client.Request(ctx, http.MethodPost, "/v1/rollback", "application/json", bytes.NewReader(body), nil)
	if err != nil {
		return none, err
	}
	wait := time.NewTimer(2 * nodeclient.ActivationPoll)
	defer wait.Stop()
	for {
		after, err := client.Status(ctx)
		if err != nil {
			return none, err
		}
		err = nodeclient.ServesApp(host, after.App, app.Name)
		if err != nil {
			return none, err
		}
		after.Nonce = ""
		if after.Activation.SHA256 == target {
			switch after.Activation.State {
			case "active":
				return after, nil
			case "pending_restart":
				if !options.JSON {
					fmt.Printf("Release %s selected on %s. Restart GoHost to activate it.\n", report.ShortRelease(target), host)
				}
				return after, nil
			case "rolled_back":
				if !options.JSON {
					report.Logs(os.Stdout, after.Logs, report.LogLines)
				}
				return none, fmt.Errorf("rollback target %s did not activate: %s", report.ShortRelease(target), after.Activation.Error)
			}
		}
		select {
		case <-ctx.Done():
			return none, exit.Timeout(fmt.Errorf("waiting for rollback to %s: %w", report.ShortRelease(target), ctx.Err()))
		case <-wait.C:
		}
		wait.Reset(nodeclient.ActivationPoll)
	}
}

// minReleasePrefix is the fewest characters of a release ID ghost rollback
// -to accepts: as many as ghost status shows. A shorter prefix could match a
// release by a typo, or the start of an ID pasted by half.
const minReleasePrefix = 12

// resolveReleasePrefix returns the ID of the one release on the host that
// begins with prefix.
func resolveReleasePrefix(ctx context.Context, client *nodeclient.Client, prefix string) (string, error) {
	err := checkReleasePrefix(prefix)
	if err != nil {
		return "", err
	}
	var releases struct {
		Releases []struct {
			SHA256 string `json:"sha256"`
		} `json:"releases"`
	}
	err = client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &releases)
	if err != nil {
		return "", err
	}
	ids := make([]string, 0, len(releases.Releases))
	for _, release := range releases.Releases {
		ids = append(ids, release.SHA256)
	}
	return matchRelease(ids, strings.ToLower(prefix))
}

// checkReleasePrefix refuses a release prefix that is not hex or is shorter
// than minReleasePrefix.
func checkReleasePrefix(prefix string) error {
	notHex := strings.TrimLeft(prefix, "0123456789abcdefABCDEF") != ""
	if notHex || len(prefix) > 64 {
		return fmt.Errorf("the release %q is not a release ID: give its ID, or at least its first %d characters, as ghost status shows them", prefix, minReleasePrefix)
	}
	if len(prefix) < minReleasePrefix {
		return fmt.Errorf("the release prefix %q is too short: give at least the first %d characters of the release ID, as ghost status shows them", prefix, minReleasePrefix)
	}
	return nil
}

// matchRelease returns the one ID in ids that begins with prefix.
func matchRelease(ids []string, prefix string) (string, error) {
	var match string
	for _, id := range ids {
		if strings.HasPrefix(id, prefix) {
			if match != "" {
				return "", fmt.Errorf("release prefix %q is ambiguous", prefix)
			}
			match = id
		}
	}
	if match == "" {
		return "", fmt.Errorf("no release matches %q", prefix)
	}
	return match, nil
}
