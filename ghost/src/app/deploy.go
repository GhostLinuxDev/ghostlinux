package app

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// ghost deploy
// Builds the app's signed release, unless choice.noBuild, and deploys it to
// each host in turn, waiting for it to start there.
func runDeploy(dir string, app config.App, options hosts.Options, choice deployOptions) error {
	names, err := options.Targets(app)
	if err != nil {
		return err
	}
	app, err = appbuild.WithHealth(app)
	if err != nil {
		return err
	}
	bin := filepath.Join(dir, "bin")
	lock, err := artifact.Lock(bin, ".deploy.lock", syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return fmt.Errorf("lock deploy: %w", err)
	}
	defer lock.Close()
	if !choice.noBuild {
		if _, err := appbuild.Build(dir, app, false, options.Verbose); err != nil {
			return err
		}
	}
	files, manifest, err := appbuild.ReadRelease(bin, app)
	if err != nil {
		return err
	}
	if manifest.VCSDirty && !choice.allowDirty {
		return fmt.Errorf("release was built with uncommitted changes in the app folder; commit them or use --allow-dirty")
	}

	var results []report.HostStatus
	var deployErr error
	// A release is tagged once, when every host named is running it. A deploy
	// only to nodes on this machine is a test, and is not tagged.
	live := !choice.dryRun && !app.Background() && manifest.VCSRevision != "" && !appbuild.OnThisMachine(app, names)
	for i, name := range names {
		status, err := deployTo(dir, app, name, files, manifest, options, choice)
		if status.Current != manifest.IDOn(status) || status.Activation.State == "pending_restart" {
			live = false
		}
		if status.App == app.Name {
			if options.JSON {
				status.Nonce = ""
				results = append(results, report.HostStatus{Host: name, Status: status})
			} else {
				if status.Activation.State == "pending_restart" {
					fmt.Printf("%s: release %s staged. Restart GoHost to activate it.\n", name, report.ShortRelease(manifest.SHA256))
				}
				report.Print(status)
			}
		}
		if err != nil {
			deployErr = fmt.Errorf("%s: %w", name, err)
			break
		}
		if !choice.dryRun && status.Activation.State == "pending_restart" && i+1 < len(names) {
			deployErr = fmt.Errorf("%s: restart and verify this host before deploying to the remaining hosts", name)
			break
		}
	}
	if options.JSON {
		err = report.PrintResults(os.Stdout, results, options.Host)
		if err != nil {
			return err
		}
	}
	if deployErr == nil && live {
		// With --json, standard output holds only the JSON.
		out := os.Stdout
		if options.JSON {
			out = os.Stderr
		}
		tag, created, err := appbuild.Tag(dir, manifest)
		switch {
		case err != nil:
			// The release is live, so a missing tag does not fail the deploy.
			fmt.Fprintf(os.Stderr, "Release not tagged: %v\n", err)
		case tag == "":
			// ghost's own repository tags no releases.
		case created:
			fmt.Fprintf(out, "Tagged %.12s as %s.\n", manifest.VCSRevision, tag)
		default:
			fmt.Fprintf(out, "Already tagged %s.\n", tag)
		}
	}
	return deployErr
}

// deployOptions are ghost deploy's own options.
type deployOptions struct {
	// noBuild deploys the signed release already built, in place of building
	// one.
	noBuild bool
	// allowDirty deploys a build of an app folder with uncommitted changes.
	allowDirty bool
	// dryRun checks the release and the hosts without uploading.
	dryRun bool
}

func deployTo(dir string, app config.App, host string, files nodeclient.ReleaseFiles, manifest appbuild.Manifest, options hosts.Options, choice deployOptions) (nodeclient.Status, error) {
	var status nodeclient.Status
	client, ctx, cleanup, err := options.Open(app, host)
	if err != nil {
		return status, err
	}
	defer cleanup()
	status, err = client.AppStatus(ctx)
	if err != nil {
		return status, err
	}
	// A renewal sends the node's settings, which only the app's folder has.
	if choice.dryRun || app.Background() {
		client.WarnBeforeExpiry(host)
	} else {
		status, err = nodecert.Renew(ctx, client, app, host, status, options.JSON)
		if err != nil {
			return status, err
		}
	}
	if !choice.dryRun {
		client.UpdateKeyList(ctx, app.Secrets, host, status, options.JSON)
	}
	if !options.JSON {
		fmt.Printf("%s current release: %s\n", host, report.ShortRelease(status.Current))
		if status.StartupError != "" {
			what := "app"
			if app.Background() {
				what = app.Kind + " " + app.Name
			}
			if app.Kind == config.KindHelper {
				fmt.Printf("%s has no usable %s: %s\n", host, what, terminal.Clean(status.StartupError))
			} else {
				fmt.Printf("%s has no running %s: %s\n", host, what, terminal.Clean(status.StartupError))
			}
		}
	}
	// The one-time value is for signing, not for output.
	nonce := status.Nonce
	status.Nonce = ""
	err = checkReleaseLimitOn(host, manifest, status)
	if err != nil {
		return status, err
	}
	configPending := false
	var serviceConfig []byte
	if !choice.dryRun && !app.Background() {
		serviceConfig, configPending, err = appbuild.SendConfig(ctx, client, dir)
		if err != nil {
			return status, err
		}
	}
	// A node says when it takes the ID apprelease gives a release. An older
	// one takes the SHA-256 of its executable.
	release := manifest.IDOn(status)
	running := status.Current == release
	volume := app.Hosts[host].Volume
	volumeChanged := status.VolumeName() != volume
	if running && !configPending && !volumeChanged {
		if !options.JSON {
			if app.Kind == config.KindHelper {
				fmt.Printf("%s: release %s is already selected. Nothing to deploy.\n", host, report.ShortRelease(release))
			} else {
				fmt.Printf("%s: release %s is already running. Nothing to deploy.\n", host, report.ShortRelease(release))
			}
		}
		return status, nil
	}
	if choice.dryRun {
		return status, nil
	}
	if running && !options.JSON {
		if configPending {
			fmt.Printf("%s: config changed. Restarting release %s to apply it.\n", host, report.ShortRelease(release))
		} else {
			fmt.Printf("%s: volume changed to %s. Restarting release %s to use it.\n", host, report.OrNone(volume), report.ShortRelease(release))
		}
	}

	releases, err := client.Releases(ctx)
	if err != nil {
		return status, err
	}
	hasRelease := slices.ContainsFunc(releases, func(r nodeclient.Release) bool { return r.SHA256 == release })
	path := "/v1/releases/" + release
	if !hasRelease {
		if err := client.Upload(ctx, path, files); err != nil {
			return status, err
		}
		if !options.JSON {
			fmt.Printf("%s: uploaded release %s\n", host, report.ShortRelease(release))
		}
	}
	request, err := appbuild.Authorize(app, host, nonce, release, serviceConfig)
	if err != nil {
		return status, err
	}
	err = client.RequestJSON(ctx, http.MethodPost, path+"/activate", request, nil)
	if err != nil {
		return status, err
	}
	if !options.JSON {
		if app.Kind == config.KindHelper {
			fmt.Printf("%s: selecting helper %s, which restarts an app that lists it\n", host, app.Name)
		} else if app.Kind == config.KindService {
			fmt.Printf("%s: waiting for service %s to stay up for %s\n", host, app.Name, app.Health.Timeout)
		} else {
			fmt.Printf("%s: waiting for %s to pass its health check at %s, for up to %s\n", host, app.Name, app.Health.Path, app.Health.Timeout)
		}
	}
	status, err = client.WaitForActivation(ctx, release)
	if err != nil {
		if err == ctx.Err() {
			return status, exit.Timeout(fmt.Errorf("waiting for activation of %s: %w", report.ShortRelease(release), err))
		}
		return status, err
	}
	switch status.Activation.State {
	case "active":
		// A GoHost from before volumes were per host ignores one.
		if status.VolumeName() != volume {
			return status, fmt.Errorf("release %s is running, but not with the volume %s: upgrade the node", report.ShortRelease(release), report.OrNone(volume))
		}
	case "rolled_back":
		return status, fmt.Errorf("release %s rolled back: %s", report.ShortRelease(release), status.Activation.Error)
	}
	return status, nil
}

// checkReleaseLimitOn refuses a release whose max_release_mb the host
// would not take: one larger than the host allows, or any to a GoHost from
// before releases could set it, which would take the release for another.
func checkReleaseLimitOn(host string, manifest appbuild.Manifest, status nodeclient.Status) error {
	if manifest.MaxReleaseMB <= status.MaxReleaseMB {
		return nil
	}
	if status.MaxReleaseMB == 0 {
		return fmt.Errorf("%s runs a GoHost that does not take max_release_mb from %s; upgrade it first", host, config.FileName)
	}
	return fmt.Errorf("%s takes max_release_mb up to %d, less than %s asks for", host, status.MaxReleaseMB, config.FileName)
}
