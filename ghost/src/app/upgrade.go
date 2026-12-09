package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
)

// systemComponent is a part of a node's system that ghost upgrade replaces.
type systemComponent struct {
	// built is the file make image builds for it, relative to the Go module
	// root, and released its name in a project release.
	built, released string
	// what names the file for a person to read.
	what string
	// booted is the SHA-256 a node's status gives for the file it booted.
	booted func(deployStatus) string
}

// systemComponents are the parts of a node ghost upgrade can replace.
var systemComponents = map[string]systemComponent{
	// The initramfs holds GoHost, the CA bundle and the deploy public keys.
	intent.ComponentGoHost: {built: filepath.Join("output", "initramfs-node.cpio.gz"), released: "initramfs-node.cpio.gz", what: "boot file",
		booted: func(status deployStatus) string { return status.Initramfs }},
	// The kernel is built with loadable modules off, so it is one file.
	intent.ComponentKernel: {built: filepath.Join("output", "bzImage"), released: "bzImage", what: "kernel",
		booted: func(status deployStatus) string { return status.Kernel }},
}

// upgradePoll is how often ghost asks a restarting node for its status.
var upgradePoll = 500 * time.Millisecond

// upgradeResult is what ghost upgrade reports for one host.
type upgradeResult struct {
	Host string `json:"host"`
	// Component is the part replaced: gohost or kernel.
	Component string `json:"component"`
	// GoHost is the SHA-256 of the GoHost executable the node runs, and
	// Previous the one it ran before. They are equal when the boot file
	// changed something else, such as the CA bundle.
	GoHost   string `json:"gohost"`
	Previous string `json:"previous,omitempty"`
	// Initramfs is the SHA-256 of the boot file the node started from.
	Initramfs string `json:"initramfs"`
	// Kernel is the SHA-256 of the kernel the node started from, and
	// PreviousKernel the one it ran before a kernel upgrade.
	Kernel         string `json:"kernel,omitempty"`
	PreviousKernel string `json:"previous_kernel,omitempty"`
	// KernelRelease is the release the running kernel gives, such as 7.3.7,
	// and PreviousKernelRelease the one before a kernel upgrade.
	KernelRelease         string `json:"kernel_release,omitempty"`
	PreviousKernelRelease string `json:"previous_kernel_release,omitempty"`
	// Version is the project release a node restarted into, when ghost
	// upgrade --release sent it whole.
	Version string `json:"version,omitempty"`
	// Restarted is false when the node already ran this file.
	Restarted bool `json:"restarted"`
	// Times says how long the restart took, where the node's GoHost can tell.
	Times *restartTimes `json:"times,omitempty"`
}

// upgradeOrder is what a bare ghost upgrade replaces, in turn on each host:
// GoHost first, since a GoHost from before ghost upgrade kernel cannot
// replace the kernel.
var upgradeOrder = []string{intent.ComponentGoHost, intent.ComponentKernel}

// upgradeFile is a file ghost upgrade sends, and the part it replaces.
type upgradeFile struct {
	name string
	path string
	data []byte
	hash string
}

// upgrade replaces a part of the system, GoHost's boot file or the kernel,
// on each host in turn with the file at path, restarting the node, and stops
// at the first host that fails. A node boots a new file once, and falls back
// to the one it had if the new one does not come up. With no name it
// replaces GoHost and then the kernel on each host, with the files make
// image built, waiting for the node to come back from each before the next.
// With from, a project release's version, it sends that release's files,
// downloaded and checked against its signed manifest, in place of local ones.
func upgrade(dir string, config appConfig, options deployOptions, name, path, from string) error {
	names := []string{name}
	if name == "" {
		if path != "" {
			return commandError{2, fmt.Errorf("--file needs a part to upgrade: ghost upgrade gohost|kernel --file <file>")}
		}
		names = upgradeOrder
	}
	if path != "" && from != "" {
		return commandError{2, fmt.Errorf("ghost upgrade takes --file or --release, not both")}
	}
	var version release.Version
	if from != "" {
		var err error
		version, err = release.ParseVersion(strings.TrimPrefix(from, "r"))
		if err != nil {
			return commandError{2, err}
		}
	}
	for _, name := range names {
		_, ok := systemComponents[name]
		if !ok {
			return commandError{2, fmt.Errorf("usage: ghost upgrade [gohost|kernel]")}
		}
	}
	if config.Kind == kindService {
		return commandError{2, fmt.Errorf("run ghost upgrade from the folder of the node's app, not of a background service")}
	}
	hosts := deployTargetNames(config, options.host)
	if len(hosts) == 0 {
		return commandError{2, fmt.Errorf("no deployment targets in %s; configure a host or use --host", configName)}
	}
	for _, host := range hosts {
		_, _, err := resolveDeployHost(config, host)
		if err != nil {
			return err
		}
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
	paths := map[string]string{}
	for _, name := range names {
		paths[name] = path
	}
	var whole *wholeRelease
	if from != "" {
		fetched, err := os.MkdirTemp("", "ghost-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(fetched)
		paths, err = fetchRelease(secrets, version, names, githubReleases{repo: projectRepository}, fetched)
		if err != nil {
			return commandError{3, err}
		}
		// A whole release goes as one, to a node that can take it.
		if name == "" {
			manifest, err := os.ReadFile(filepath.Join(fetched, manifestFile))
			if err != nil {
				return err
			}
			whole = &wholeRelease{version: version, manifest: manifest}
		}
	}
	// Every file is read before any host is asked, so a missing one stops
	// the upgrade before it starts.
	var files []upgradeFile
	for _, name := range names {
		file, err := readUpgradeFile(dir, name, paths[name])
		if err != nil {
			return err
		}
		files = append(files, file)
		if !options.asJSON {
			fmt.Printf("GoHost %s %s (%s, %d bytes)\n", systemComponents[name].what, file.path, file.hash[:12], len(file.data))
		}
	}
	var results []upgradeResult
	var upgradeErr error
hosts:
	for _, host := range hosts {
		if whole != nil {
			result, taken, err := upgradeReleaseHost(dir, config, host, *whole, files, options)
			if err != nil {
				upgradeErr = fmt.Errorf("%s: %w", host, err)
				break hosts
			}
			if taken {
				results = append(results, result)
				if !options.asJSON {
					printUpgrade(host, intent.ComponentRelease, result)
				}
				continue
			}
			if !options.asJSON {
				fmt.Printf("%s: its GoHost cannot take a whole release, so the boot file and kernel go one at a time.\n", host)
			}
		}
		for _, file := range files {
			result, err := upgradeHost(dir, config, host, file.name, file.data, file.hash, options)
			if err != nil {
				if len(files) > 1 {
					err = fmt.Errorf("%s: %w", systemComponents[file.name].what, err)
				}
				upgradeErr = fmt.Errorf("%s: %w", host, err)
				break hosts
			}
			result.Component = file.name
			results = append(results, result)
			if !options.asJSON {
				printUpgrade(host, file.name, result)
			}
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

// readUpgradeFile reads the file for the part name: the one at path, or
// the one make image built when path is "".
func readUpgradeFile(dir, name, path string) (upgradeFile, error) {
	component := systemComponents[name]
	if path == "" {
		var err error
		path, err = builtFile(dir, component.built)
		if err != nil {
			return upgradeFile{}, commandError{2, err}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return upgradeFile{}, commandError{2, fmt.Errorf("read the %s (run make image first, or name one with --file): %w", component.what, err)}
	}
	sum := sha256.Sum256(data)
	return upgradeFile{name: name, path: path, data: data, hash: hex.EncodeToString(sum[:])}, nil
}

// printUpgrade says what ghost upgrade did to one host.
func printUpgrade(host, name string, result upgradeResult) {
	component := systemComponents[name]
	switch {
	case name == intent.ComponentRelease && !result.Restarted:
		fmt.Printf("%s: already runs release %s. Nothing to upgrade.\n", host, result.Version)
	case name == intent.ComponentRelease:
		fmt.Printf("%s: restarted with release %s: GoHost %s, which was %s, and kernel %s, which was %s.\n", host, result.Version,
			short(result.GoHost), short(result.Previous), kernelName(result.KernelRelease, short(result.Kernel)),
			kernelName(result.PreviousKernelRelease, short(result.PreviousKernel)))
	case !result.Restarted:
		fmt.Printf("%s: already started from this %s. Nothing to upgrade.\n", host, component.what)
	case name == intent.ComponentKernel:
		fmt.Printf("%s: restarted with kernel %s, which was %s.\n", host,
			kernelName(result.KernelRelease, short(result.Kernel)), kernelName(result.PreviousKernelRelease, short(result.PreviousKernel)))
	case result.GoHost == result.Previous:
		fmt.Printf("%s: restarted with the new boot file. GoHost itself is unchanged at %s.\n", host, short(result.GoHost))
	default:
		fmt.Printf("%s: restarted with GoHost %s, which was %s.\n", host, short(result.GoHost), short(result.Previous))
	}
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
			return "", fmt.Errorf("no go.mod found above %s; name the file with --file", dir)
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

// errNoUpgrade is returned for a host whose image came before ghost upgrade.
var errNoUpgrade = errors.New("this node's image cannot replace GoHost; put a new image on it, once")

// errNoKernelUpgrade is returned for a host whose GoHost came before ghost
// upgrade kernel.
var errNoKernelUpgrade = errors.New("this node's GoHost cannot replace its kernel; run ghost upgrade gohost first")

// upgradeHost sends the file for the component name to one host and waits
// for the node to come back having started from it.
func upgradeHost(dir string, config appConfig, host, name string, file []byte, hash string, options deployOptions) (upgradeResult, error) {
	result := upgradeResult{Host: host}
	component := systemComponents[name]
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return result, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	var before deployStatus
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &before)
	if err != nil {
		return result, err
	}
	err = servesApp(host, before.App, config.Name)
	if err != nil {
		return result, err
	}
	if before.Initramfs == "" {
		return result, errNoUpgrade
	}
	if component.booted(before) == "" {
		return result, errNoKernelUpgrade
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease = before.GoHost, before.Initramfs, before.Kernel, before.KernelRelease
	if component.booted(before) == hash {
		return result, nil
	}
	if before.Nonce == "" {
		return result, errOldImage
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return result, commandError{3, err}
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return result, commandError{3, err}
	}
	statement, err := intent.SignSystem(key, intent.System{Component: name, SHA256: hash, Size: int64(len(file)), Nonce: before.Nonce})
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
	}{{"file", file}, {"statement", signed}} {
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
		fmt.Printf("%s: sending the %s. The node restarts when it has it.\n", host, component.what)
	}
	err = client.request(ctx, http.MethodPut, "/v1/system/"+name, writer.FormDataContentType(), &body, nil)
	if err != nil {
		return result, err
	}
	agreed := time.Now()
	if name == intent.ComponentKernel {
		result.PreviousKernel, result.PreviousKernelRelease = before.Kernel, before.KernelRelease
	} else {
		result.Previous = before.GoHost
	}

	// A node that gives its uptime has restarted when it answers, so one
	// still on the old file fell back to it. One from before ghost restart
	// may not have stopped yet.
	oldFile, fellBack := false, false
	after, err := waitForRestart(ctx, client, agreed, upgradePoll, func(after deployStatus) bool {
		oldFile = component.booted(after) != hash
		fellBack = oldFile && after.UptimeMS != nil
		return !oldFile || fellBack
	})
	if err != nil {
		if oldFile {
			err = fmt.Errorf("it still reports the %s it had", component.what)
		}
		return result, commandError{5, fmt.Errorf("the node took the %s, but did not come back running it within %s: %w", component.what, options.timeout, err)}
	}
	if fellBack {
		return result, commandError{5, fmt.Errorf("the new %s did not boot, so the node fell back to the one it had, which it runs now", component.what)}
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease, result.Restarted = after.GoHost, after.Initramfs, after.Kernel, after.KernelRelease, true
	times, ok := measureRestart(time.Since(agreed), after)
	if ok {
		result.Times = &times
	}
	if after.Current != before.Current {
		return result, fmt.Errorf("the node restarted with the new %s, but runs release %s where it ran %s: %s",
			component.what, orNone(after.Current), orNone(before.Current), after.StartupError)
	}
	return result, nil
}

// wholeRelease is a project release ghost upgrade --release sends as one.
type wholeRelease struct {
	version  release.Version
	manifest []byte
}

// upgradeReleaseHost sends a project release's manifest, kernel and
// initramfs to one host, which boots them once together, and waits for it to
// come back running both. It returns taken false, having sent nothing, when
// the node's GoHost cannot take a whole release.
func upgradeReleaseHost(dir string, config appConfig, host string, whole wholeRelease, files []upgradeFile, options deployOptions) (upgradeResult, bool, error) {
	result := upgradeResult{Host: host, Component: intent.ComponentRelease, Version: whole.version.String()}
	var kernel, initramfs upgradeFile
	for _, file := range files {
		switch file.name {
		case intent.ComponentKernel:
			kernel = file
		case intent.ComponentGoHost:
			initramfs = file
		}
	}
	client, err := newDeployClient(dir, config, host, config.Hosts[host].Address, options.verbose)
	if err != nil {
		return result, false, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()
	var before deployStatus
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &before)
	if err != nil {
		return result, false, err
	}
	err = servesApp(host, before.App, config.Name)
	if err != nil {
		return result, false, err
	}
	if before.Updates == nil || before.Nonce == "" {
		return result, false, nil
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease = before.GoHost, before.Initramfs, before.Kernel, before.KernelRelease
	if before.Kernel == kernel.hash && before.Initramfs == initramfs.hash {
		return result, true, nil
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return result, true, commandError{3, err}
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return result, true, commandError{3, err}
	}
	statement, err := intent.SignSystem(key, intent.System{Component: intent.ComponentRelease, SHA256: release.HashFile(whole.manifest),
		Size: int64(len(whole.manifest)), Nonce: before.Nonce})
	if err != nil {
		return result, true, err
	}
	signed, err := json.Marshal(statement)
	if err != nil {
		return result, true, err
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"manifest", whole.manifest}, {"kernel", kernel.data}, {"initramfs", initramfs.data}, {"statement", signed}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			return result, true, err
		}
		_, err = part.Write(field.data)
		if err != nil {
			return result, true, err
		}
	}
	err = writer.Close()
	if err != nil {
		return result, true, err
	}
	if !options.asJSON {
		fmt.Printf("%s: sending release %s. The node restarts when it has it.\n", host, whole.version)
	}
	err = client.request(ctx, http.MethodPut, "/v1/system/release", writer.FormDataContentType(), &body, nil)
	if err != nil {
		return result, true, err
	}
	agreed := time.Now()
	result.Previous, result.PreviousKernel, result.PreviousKernelRelease = before.GoHost, before.Kernel, before.KernelRelease

	// The node runs the release only once it reports both files. One that
	// gives its uptime and reports either old file fell back.
	oldFiles, fellBack := false, false
	after, err := waitForRestart(ctx, client, agreed, upgradePoll, func(after deployStatus) bool {
		oldFiles = after.Kernel != kernel.hash || after.Initramfs != initramfs.hash
		fellBack = oldFiles && after.UptimeMS != nil
		return !oldFiles || fellBack
	})
	if err != nil {
		if oldFiles {
			err = errors.New("it still reports the files it had")
		}
		return result, true, commandError{5, fmt.Errorf("the node took release %s, but did not come back running it within %s: %w", whole.version, options.timeout, err)}
	}
	if fellBack {
		return result, true, commandError{5, fmt.Errorf("release %s did not run, or the app did not start on it, so the node fell back to the files it had", whole.version)}
	}
	result.GoHost, result.Initramfs, result.Kernel, result.KernelRelease, result.Restarted = after.GoHost, after.Initramfs, after.Kernel, after.KernelRelease, true
	times, ok := measureRestart(time.Since(agreed), after)
	if ok {
		result.Times = &times
	}
	if after.Current != before.Current {
		return result, true, fmt.Errorf("the node restarted with release %s, but runs app release %s where it ran %s: %s",
			whole.version, orNone(after.Current), orNone(before.Current), after.StartupError)
	}
	return result, true, nil
}
