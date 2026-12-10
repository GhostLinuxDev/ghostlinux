package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// The files make image builds, relative to the Go module root, which ghost
// upgrade --local sends.
var (
	builtKernel    = filepath.Join("output", "bzImage")
	builtInitramfs = filepath.Join("output", "initramfs-node.cpio.gz")
)

// projectReleases is where ghost upgrade fetches releases and channel files.
// A test replaces it.
var projectReleases releaseHost = githubReleases{repo: projectRepository}

// upgradePoll is how often ghost asks a restarting node for its status.
var upgradePoll = 500 * time.Millisecond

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

// upgradeResult is what ghost upgrade reports for one host.
type upgradeResult struct {
	Host string `json:"host"`
	// Release names what was sent: release 2026.12.4, or build
	// local-3f2a9c81d0e4.
	Release string `json:"release"`
	// GoHost is the SHA-256 of the GoHost executable the node runs, and
	// Previous the one it ran before. They are equal when the initramfs
	// changed something else, such as the CA bundle.
	GoHost   string `json:"gohost"`
	Previous string `json:"previous,omitempty"`
	// Initramfs is the SHA-256 of the boot file the node started from.
	Initramfs string `json:"initramfs"`
	// Kernel is the SHA-256 of the kernel the node started from, and
	// PreviousKernel the one it ran before.
	Kernel         string `json:"kernel,omitempty"`
	PreviousKernel string `json:"previous_kernel,omitempty"`
	// KernelRelease is the release the running kernel gives, such as 7.3.7,
	// and PreviousKernelRelease the one before.
	KernelRelease         string `json:"kernel_release,omitempty"`
	PreviousKernelRelease string `json:"previous_kernel_release,omitempty"`
	// Restarted is false when the node already ran these files.
	Restarted bool `json:"restarted"`
	// Times says how long the restart took.
	Times *restartTimes `json:"times,omitempty"`
}

// upgradeFile is a kernel or initramfs ghost upgrade sends.
type upgradeFile struct {
	path string
	data []byte
	hash string
}

// systemPair is a kernel and initramfs, and the signed manifest that names
// them, which a node boots once together and keeps together.
type systemPair struct {
	// name is release 2026.12.4 or build local-3f2a9c81d0e4.
	name              string
	manifest          []byte
	kernel, initramfs upgradeFile
}

// upgrade replaces the kernel and GoHost's initramfs on each host in turn,
// together, restarting the node, and stops at the first host that fails. A
// node boots the new pair once, and falls back to the pair it had if the new
// one does not come up. With no options it sends the release the hosts'
// channel names; with choice.release a given release, from GitHub and checked
// against its signed manifest; with choice.local what make image built, under
// a manifest ghost signs for it.
func upgrade(dir string, config appConfig, options deployOptions, choice upgradeOptions) error {
	if choice.local && choice.release != "" {
		return commandError{2, fmt.Errorf("ghost upgrade takes --local or --release, not both")}
	}
	if !choice.local && (choice.kernel != "" || choice.initramfs != "") {
		return commandError{2, fmt.Errorf("--kernel and --initramfs go with --local")}
	}
	var version release.Version
	if choice.release != "" {
		var err error
		version, err = release.ParseVersion(strings.TrimPrefix(choice.release, "r"))
		if err != nil {
			return commandError{2, err}
		}
	}
	if config.Kind == kindService {
		return commandError{2, fmt.Errorf("run ghost upgrade from the folder of the node's app, not of a background service")}
	}
	hosts, err := targetHosts(config, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return commandError{2, fmt.Errorf("--timeout must be positive")}
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return commandError{3, err}
	}
	err = checkReleaseKey(secrets)
	if err != nil {
		return commandError{3, err}
	}

	// Every file is read and checked before any host is asked to take it,
	// so a missing one stops the upgrade before it starts.
	var pair systemPair
	if choice.local {
		pair, err = localPair(dir, secrets, choice)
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
			version, manifest, err = channelRelease(dir, config, hosts, secrets, options, fetched)
			if err != nil {
				return err
			}
		}
		pair, err = fetchRelease(secrets, version, projectReleases, fetched)
		if err != nil {
			return commandError{3, err}
		}
		if manifest != "" && release.HashFile(pair.manifest) != manifest {
			return commandError{3, fmt.Errorf("the manifest of release %s is not the one its channel names", version)}
		}
	}
	if !options.asJSON {
		fmt.Printf("GoHost %s: kernel %s (%s, %d bytes), boot file %s (%s, %d bytes)\n", pair.name,
			pair.kernel.path, short(pair.kernel.hash), len(pair.kernel.data),
			pair.initramfs.path, short(pair.initramfs.hash), len(pair.initramfs.data))
	}

	var results []upgradeResult
	var upgradeErr error
	for _, host := range hosts {
		result, err := upgradeHost(dir, config, host, pair, options)
		if err != nil {
			upgradeErr = fmt.Errorf("%s: %w", host, err)
			break
		}
		results = append(results, result)
		if !options.asJSON {
			printUpgrade(host, result)
		}
	}
	if options.asJSON && len(results) != 0 {
		err := json.NewEncoder(os.Stdout).Encode(results)
		if err != nil {
			return err
		}
	}
	return upgradeErr
}

// localPair reads the kernel and initramfs make image built, or the files
// choice names in place of either, and signs a manifest for them with the
// deploy key, as a local build named for the two files.
func localPair(dir, secrets string, choice upgradeOptions) (systemPair, error) {
	kernel, err := readUpgradeFile(dir, builtKernel, choice.kernel, "kernel")
	if err != nil {
		return systemPair{}, err
	}
	initramfs, err := readUpgradeFile(dir, builtInitramfs, choice.initramfs, "boot file")
	if err != nil {
		return systemPair{}, err
	}
	deploy, err := loadDeployKey(secrets)
	if err != nil {
		return systemPair{}, commandError{3, err}
	}
	build := "local-" + release.HashFile([]byte(kernel.hash + initramfs.hash))[:12]
	oldest := ghostVersion()
	if oldest == "" {
		oldest = "v0.0.0"
	}
	manifest, err := release.SignManifest(release.Manifest{Build: build, Ghost: oldest, Files: []release.File{
		{Name: releaseKernel, SHA256: kernel.hash, Size: int64(len(kernel.data))},
		{Name: releaseInitramfs, SHA256: initramfs.hash, Size: int64(len(initramfs.data))},
	}}, keys.Ed25519Signer(deploy))
	if err != nil {
		return systemPair{}, err
	}
	return systemPair{name: "build " + build, manifest: manifest, kernel: kernel, initramfs: initramfs}, nil
}

// channelRelease returns the release the channel of every host names, and
// the SHA-256 of its manifest, from the channel's file, signed. The hosts
// must follow one channel.
func channelRelease(dir string, config appConfig, hosts []string, secrets string, options deployOptions, fetched string) (release.Version, string, error) {
	channel := ""
	for _, host := range hosts {
		status, err := readHostStatus(dir, config, host, options)
		if err != nil {
			return release.Version{}, "", fmt.Errorf("%s: %w", host, err)
		}
		follows := status.Updates.Channel
		if follows == "" || follows == settings.ChannelNone {
			return release.Version{}, "", commandError{2, fmt.Errorf("%s follows no channel: name a release with --release, or send a local build with --local", host)}
		}
		if channel != "" && follows != channel {
			return release.Version{}, "", commandError{2, fmt.Errorf("the hosts follow the %s and %s channels: name a release with --release, or upgrade one with --host", channel, follows)}
		}
		channel = follows
	}
	keyring, err := operatorKeyring(secrets)
	if err != nil {
		return release.Version{}, "", commandError{3, err}
	}
	name := channel + ".json"
	found, err := projectReleases.download(channelsRelease, name, fetched)
	if err != nil {
		return release.Version{}, "", commandError{3, err}
	}
	if !found {
		return release.Version{}, "", commandError{3, fmt.Errorf("no release is published for the %s channel", channel)}
	}
	data, err := os.ReadFile(filepath.Join(fetched, name))
	if err != nil {
		return release.Version{}, "", err
	}
	named, err := release.OpenChannel(data, keyring)
	if err != nil {
		return release.Version{}, "", commandError{3, fmt.Errorf("the %s channel: %w", channel, err)}
	}
	if named.Channel != channel {
		return release.Version{}, "", commandError{3, fmt.Errorf("the published %s is for the %s channel", name, named.Channel)}
	}
	if !options.asJSON {
		fmt.Printf("The %s channel names release %s.\n", channel, named.Version)
	}
	return named.Version, named.Manifest, nil
}

// readHostStatus reads one host's status.
func readHostStatus(dir string, config appConfig, host string, options deployOptions) (deployStatus, error) {
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return deployStatus{}, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	return client.status(ctx)
}

// checkReleaseKey returns nil if the deploy key may sign releases in the
// operator's key list, as a node that holds the list checks, so that a key
// without the release scope, such as one for CI, is refused before any file
// is sent. Without a key list there is nothing to check: a node then trusts
// its image's deploy key with every scope.
func checkReleaseKey(secrets string) error {
	if !exists(keyListPath(secrets)) {
		return nil
	}
	_, list, err := readKeyListFile(secrets)
	if err != nil {
		return err
	}
	deploy, err := loadDeployKey(secrets)
	if err != nil {
		return err
	}
	err = list.Allows(keys.Ed25519Signer(deploy).Public(), keys.ScopeRelease, "", keyClock())
	if err != nil {
		return fmt.Errorf("the key list does not let this machine's deploy key sign releases, so no node would take the upgrade: %w", err)
	}
	return nil
}

// readUpgradeFile reads the file at path, or the one make image built at
// built when path is "". what names it for a person to read.
func readUpgradeFile(dir, built, path, what string) (upgradeFile, error) {
	if path == "" {
		var err error
		path, err = builtFile(dir, built)
		if err != nil {
			return upgradeFile{}, commandError{2, err}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return upgradeFile{}, commandError{2, fmt.Errorf("read the %s (run make image first, or name one with --%s): %w", what, flagFor(built), err)}
	}
	return upgradeFile{path: path, data: data, hash: release.HashFile(data)}, nil
}

// flagFor names the option that sends another file in place of built.
func flagFor(built string) string {
	if built == builtKernel {
		return "kernel"
	}
	return "initramfs"
}

// printUpgrade says what ghost upgrade did to one host.
func printUpgrade(host string, result upgradeResult) {
	if !result.Restarted {
		fmt.Printf("%s: already runs %s. Nothing to upgrade.\n", host, result.Release)
		return
	}
	gohost := fmt.Sprintf("GoHost %s, which was %s", short(result.GoHost), short(result.Previous))
	if result.GoHost == result.Previous {
		gohost = fmt.Sprintf("GoHost unchanged at %s", short(result.GoHost))
	}
	kernel := fmt.Sprintf("kernel %s, which was %s", kernelName(result.KernelRelease, short(result.Kernel)),
		kernelName(result.PreviousKernelRelease, short(result.PreviousKernel)))
	if result.Kernel == result.PreviousKernel {
		kernel = fmt.Sprintf("kernel unchanged at %s", kernelName(result.KernelRelease, short(result.Kernel)))
	}
	fmt.Printf("%s: restarted with %s: %s, and %s.\n", host, result.Release, gohost, kernel)
	if result.Times != nil {
		fmt.Printf("%s: %s.\n", host, result.Times)
	}
}

// builtFile returns the file at built, relative to the root of the Go module
// that dir is in.
func builtFile(dir, built string) (string, error) {
	for root := dir; ; root = filepath.Dir(root) {
		if exists(filepath.Join(root, "go.mod")) {
			return filepath.Join(root, built), nil
		}
		if filepath.Dir(root) == root {
			return "", fmt.Errorf("no go.mod found above %s; name the files with --kernel and --initramfs", dir)
		}
	}
}

// kernelName names a kernel by its release, where the node gave one, and
// its hash.
func kernelName(release, hash string) string {
	if release == "" {
		return hash
	}
	return "Linux " + release + ", " + hash
}

// short shortens a hash for a person to read.
func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return orNone(hash)
}

// upgradeHost sends pair's manifest, kernel and initramfs to one host, which
// boots them once together, and waits for it to come back running both.
func upgradeHost(dir string, config appConfig, host string, pair systemPair, options deployOptions) (upgradeResult, error) {
	result := upgradeResult{Host: host, Release: pair.name}
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return result, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	before, err := client.status(ctx)
	if err != nil {
		return result, err
	}
	err = servesApp(host, before.App, config.Name)
	if err != nil {
		return result, err
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease = before.GoHost, before.Initramfs, before.Kernel, before.KernelRelease
	if before.Kernel == pair.kernel.hash && before.Initramfs == pair.initramfs.hash {
		return result, nil
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return result, commandError{3, err}
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return result, commandError{3, err}
	}
	statement, err := intent.SignSystem(key, intent.System{Component: intent.ComponentRelease, SHA256: release.HashFile(pair.manifest),
		Size: int64(len(pair.manifest)), Nonce: before.Nonce})
	if err != nil {
		return result, err
	}
	signed, err := json.Marshal(statement)
	if err != nil {
		return result, err
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"manifest", pair.manifest}, {"kernel", pair.kernel.data}, {"initramfs", pair.initramfs.data}, {"statement", signed}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			return result, err
		}
		_, err = part.Write(field.data)
		if err != nil {
			return result, err
		}
	}
	err = writer.Close()
	if err != nil {
		return result, err
	}
	if !options.asJSON {
		fmt.Printf("%s: sending %s. The node restarts when it has it.\n", host, pair.name)
	}
	err = client.request(ctx, http.MethodPut, "/v1/system/release", writer.FormDataContentType(), &body, nil)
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
	after, err := waitForRestart(ctx, client, agreed, upgradePoll)
	if err != nil {
		return result, commandError{5, fmt.Errorf("the node took %s, but did not come back running it within %s: %w", pair.name, options.timeout, err)}
	}
	if after.Kernel != pair.kernel.hash || after.Initramfs != pair.initramfs.hash {
		return result, commandError{5, fmt.Errorf("%s did not run, or the app did not start on it, so the node fell back to the files it had", pair.name)}
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease, result.Restarted = after.GoHost, after.Initramfs, after.Kernel, after.KernelRelease, true
	times := measureRestart(time.Since(agreed), after)
	result.Times = &times
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted with %s, but runs app release %s where it ran %s: %s",
			pair.name, orNone(after.Current), orNone(before.Current), after.StartupError)
	}
	return result, nil
}
