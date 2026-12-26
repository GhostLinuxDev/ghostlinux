package app

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// ghost upgrade
// Replaces the kernel and GoHost's initramfs on each host in turn, together,
// restarting the node, and stops at the first host that fails. A node boots
// the new pair once, and falls back to the pair it had if the new one does
// not come up. With no options it sends the release the hosts' channel
// names; with choice.release a given release, from GitHub and checked
// against its signed manifest; with choice.local what make image built,
// under a manifest ghost signs for it.
func runUpgrade(dir string, app config.App, options hosts.Options, choice upgradeOptions) error {
	if choice.local && choice.release != "" {
		return exit.Usage(fmt.Errorf("ghost upgrade takes --local or --release, not both"))
	}
	if !choice.local && (choice.kernel != "" || choice.initramfs != "") {
		return exit.Usage(fmt.Errorf("--kernel and --initramfs go with --local"))
	}
	var version release.Version
	if choice.release != "" {
		var err error
		version, err = release.ParseVersion(strings.TrimPrefix(choice.release, "r"))
		if err != nil {
			return exit.Usage(err)
		}
	}
	if app.Background() {
		return exit.Usage(fmt.Errorf("run ghost upgrade from the folder of the node's app, not of a %s", app.What()))
	}
	names, err := options.Targets(app)
	if err != nil {
		return err
	}
	err = keylist.CheckReleaseKey(app.Secrets)
	if err != nil {
		return exit.Failed(err)
	}

	// Every file is read and checked before any host is asked to take it,
	// so a missing one stops the upgrade before it starts.
	var pair systemrelease.Pair
	if choice.local {
		pair, err = systemrelease.Local(dir, app.Secrets, choice.kernel, choice.initramfs)
		if err != nil {
			return err
		}
	} else {
		fetched, err := os.MkdirTemp("", "ghost-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(fetched)
		manifest := ""
		if version.IsZero() {
			version, manifest, err = channelRelease(app, names, options, fetched)
			if err != nil {
				return err
			}
		}
		pair, err = systemrelease.Fetch(app.Secrets, version, projectReleases, fetched)
		if err != nil {
			return exit.Failed(err)
		}
		if manifest != "" && release.HashFile(pair.Manifest) != manifest {
			return exit.Failed(fmt.Errorf("the manifest of release %s is not the one its channel names", version))
		}
	}
	if !options.JSON {
		fmt.Printf("GoHost %s: kernel %s (%s, %d bytes), boot file %s (%s, %d bytes)\n", pair.Name,
			pair.Kernel.Path, report.Short(pair.Kernel.Hash), len(pair.Kernel.Data),
			pair.Initramfs.Path, report.Short(pair.Initramfs.Hash), len(pair.Initramfs.Data))
	}

	return hosts.Run(names, options.JSON, func(host string) (report.Upgrade, error) {
		return upgradeHost(app, host, pair, options)
	})
}

// projectReleases is where ghost upgrade fetches releases and channel files.
// A test replaces it.
var projectReleases systemrelease.Host = github.Releases{Repo: github.Project}

// upgradeOptions are ghost upgrade's own options. With none, it sends the
// release the hosts' channel names.
type upgradeOptions struct {
	// release is a project release to send, such as 2026.12.4.
	release string
	// local sends what make image built, as a local build. kernel and
	// initramfs name other files to send in place of either.
	local             bool
	kernel, initramfs string
}

// channelRelease returns the release the channel of every host names, and
// the SHA-256 of its manifest, from the channel's file, signed. The hosts
// must follow one channel.
func channelRelease(app config.App, hosts []string, options hosts.Options, fetched string) (release.Version, string, error) {
	channel := ""
	for _, host := range hosts {
		status, err := readHostStatus(app, host, options)
		if err != nil {
			return release.Version{}, "", fmt.Errorf("%s: %w", host, err)
		}
		follows := status.Updates.Channel
		if follows == "" || follows == settings.ChannelNone {
			return release.Version{}, "", exit.Usage(fmt.Errorf("%s follows no channel: name a release with --release, or send a local build with --local", host))
		}
		if channel != "" && follows != channel {
			return release.Version{}, "", exit.Usage(fmt.Errorf("the hosts follow the %s and %s channels: name a release with --release, or upgrade one with --host", channel, follows))
		}
		channel = follows
	}
	keyring, err := keylist.Keyring(app.Secrets)
	if err != nil {
		return release.Version{}, "", exit.Failed(err)
	}
	named, err := systemrelease.ReadChannel(projectReleases, fetched, channel, keyring)
	if err != nil {
		return release.Version{}, "", exit.Failed(err)
	}
	if named == nil {
		return release.Version{}, "", exit.Failed(fmt.Errorf("no release is published for the %s channel", channel))
	}
	if !options.JSON {
		fmt.Printf("The %s channel names release %s.\n", channel, named.Version)
	}
	return named.Version, named.Manifest, nil
}

// readHostStatus reads one host's status.
func readHostStatus(app config.App, host string, options hosts.Options) (nodeclient.Status, error) {
	client, ctx, cleanup, err := options.Open(app, host)
	if err != nil {
		return nodeclient.Status{}, err
	}
	defer cleanup()
	return client.Status(ctx)
}

// upgradeHost sends pair's manifest, kernel and initramfs to one host, which
// boots them once together, and waits for it to come back running both.
func upgradeHost(app config.App, host string, pair systemrelease.Pair, options hosts.Options) (report.Upgrade, error) {
	result := report.Upgrade{Host: host, Release: pair.Name}
	client, ctx, cleanup, err := options.Open(app, host)
	if err != nil {
		return result, err
	}
	defer cleanup()
	before, err := client.AppStatus(ctx, host, app.Name)
	if err != nil {
		return result, err
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease = before.GoHost, before.Initramfs, before.Kernel, before.KernelRelease
	if before.Kernel == pair.Kernel.Hash && before.Initramfs == pair.Initramfs.Hash {
		return result, nil
	}
	body, contentType, err := pair.UploadBody(app.Secrets, before.Nonce)
	if err != nil {
		return result, err
	}
	if !options.JSON {
		fmt.Printf("%s: sending %s. The node restarts when it has it.\n", host, pair.Name)
	}
	// Any boot after the request was sent is the restart, however soon the
	// node restarts after it answers.
	sent := time.Now()
	err = client.Request(ctx, http.MethodPut, "/v1/system/release", contentType, body, nil)
	if err != nil && strings.Contains(err.Error(), "has no version") {
		return result, fmt.Errorf("the node's GoHost is too old to take a local build: upgrade it to a release first, with ghost upgrade or ghost upgrade --release: %w", err)
	}
	if err != nil {
		return result, err
	}
	agreed := time.Now()
	result.Previous, result.PreviousKernel, result.PreviousKernelRelease = before.GoHost, before.Kernel, before.KernelRelease

	// The node runs the pair only once it reports both files. One that
	// answers from a new boot and reports either old file fell back.
	after, err := client.WaitForRestart(ctx, sent, nodeclient.RestartPoll)
	if err != nil {
		return result, exit.Timeout(fmt.Errorf("the node took %s, but did not come back running it within %s: %w", pair.Name, options.Timeout, err))
	}
	if after.Kernel != pair.Kernel.Hash || after.Initramfs != pair.Initramfs.Hash {
		return result, exit.Timeout(fmt.Errorf("%s did not run, or the app did not start on it, so the node fell back to the files it had", pair.Name))
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease, result.Restarted = after.GoHost, after.Initramfs, after.Kernel, after.KernelRelease, true
	times := nodeclient.MeasureRestart(time.Since(agreed), after)
	result.Times = &times
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted with %s, but runs app release %s where it ran %s: %s",
			pair.Name, report.OrNone(after.Current), report.OrNone(before.Current), after.StartupError)
	}
	return result, nil
}
