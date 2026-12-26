package app

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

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
	return runForStatus(app, options, func(name string, multiple bool) (nodeclient.Status, error) {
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
	client, ctx, cleanup, err := options.Open(app, host)
	if err != nil {
		return none, err
	}
	defer cleanup()

	before, err := client.AppStatus(ctx, host, app.Name)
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
	err = client.RequestJSON(ctx, http.MethodPost, "/v1/rollback", request, nil)
	if err != nil {
		return none, err
	}
	after, err := client.WaitForActivation(ctx, host, app.Name, target)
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
	releases, err := client.Releases(ctx)
	if err != nil {
		return "", err
	}
	ids := make([]string, 0, len(releases))
	for _, release := range releases {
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
