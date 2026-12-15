package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// kindService marks a background service in ghost.json, in its release
// manifest and in its deploy intents.
const kindService = "service"

// kindHelper marks a helper in the same places: a release a node stores
// among its services and never starts, which an app that lists it in
// "helpers" may run at /helpers/<name>.
const kindHelper = "helper"

// maxHelpers is how many helpers an app may list, which a node enforces.
const maxHelpers = 8

// helperName is the form of a helper's name, which is a service's.
var helperName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// configName is ghost's config file, relative to the app folder. Its
// presence marks a folder as a GoHost app.
const configName = "secrets/ghost.json"

// buildTarget is the make target that builds the app's executable to
// binaryName, in whatever language the app is written.
const buildTarget = "ghost-build"

// binaryName is the app's executable, relative to the app folder.
const binaryName = "bin/app"

// makefileName is the Makefile ghost init writes for a Go app when the
// folder has none.
const makefileName = "Makefile"

const goMakefile = `# ghost build and ghost deploy run make ghost-build, which must write a static
# Linux executable for x86-64 to bin/app.
.PHONY: ghost-build
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -mod=readonly -ldflags='-s -w' -o bin/app .
`

type appConfig struct {
	Schema int    `json:"schema"`
	Name   string `json:"name"`
	// Kind is "service" for a background service, which runs beside the
	// node's app with no port and no health path, and "helper" for a helper,
	// which never runs by itself. It is empty for the app.
	Kind string `json:"kind,omitempty"`
	// Helpers names the helpers the app runs, each deployed to the node from
	// a folder of its own. Only the app may list any.
	Helpers []string `json:"helpers,omitempty"`
	// MaxRequestBytes and RequestTimeout ask the node's proxy to let this
	// app take a larger request body than 100 MiB, and a request longer
	// than the 5 minutes its body and 10 its response may take. Only the
	// app may set them, and a node allows no more than a ceiling of its own.
	MaxRequestBytes int64  `json:"max_request_bytes,omitempty"`
	RequestTimeout  string `json:"request_timeout,omitempty"`
	// MaxReleaseMB asks a node to take a larger executable than its own
	// limit of 64, in MiB.
	MaxReleaseMB int64                 `json:"max_release_mb,omitempty"`
	Health       health                `json:"health"`
	Hosts        map[string]deployHost `json:"hosts,omitempty"`
	// Secrets is the folder holding ghost's credentials, relative to the app
	// folder or absolute. It defaults to the operator's config folder,
	// ~/.config/ghost.
	Secrets string `json:"secrets,omitempty"`
}

// deployHost is one node. Beside its address, it holds the settings ghost
// enrol gives the node: an image holds none of them.
type deployHost struct {
	Address string `json:"address"`
	Manual  bool   `json:"manual,omitempty"`
	// HTTPS is the hostname or IPv4 address the node serves to the public.
	// It defaults to the host in Address. A hostname gets a Let's Encrypt
	// certificate.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom lists more hostnames pointed at the node, such as
	// www.example.com, which it redirects to HTTPS.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// RedirectPort80 opens port 80 on the node to redirect plain HTTP to
	// HTTPS. It is off by default, and only a site with old http:// links
	// needs it: certificates do not.
	RedirectPort80 bool `json:"redirect_port_80,omitempty"`
	// Name is the node's Linux hostname and its name on events.
	Name string `json:"name,omitempty"`
	// LogURL is where GoHost on the node posts its events.
	LogURL string `json:"log_url,omitempty"`
	// Private is the node's address on a private network, with the size of
	// that network, such as 10.131.0.7/16, for its second network card.
	Private string `json:"private,omitempty"`
	// Volume names the volume attached to this host that the app or the
	// background service keeps its data on, as the host's provider names it,
	// such as "volume-ghost". The node mounts it at /data for the release,
	// which alone may write to it. A volume attaches to one host, so each
	// host names its own. A helper names none: it uses the app's.
	Volume string `json:"volume,omitempty"`
	// Debug logs every request on the node.
	Debug bool `json:"debug,omitempty"`
	// RelaxLimits lifts the node's limits on connections and requests to
	// its deploy API. It is for the checks, and is unset on a real node.
	RelaxLimits bool `json:"relax_limits,omitempty"`
	// DeployFrom lists the IPv4 addresses and networks, such as 203.0.113.7
	// or 198.51.100.0/24, that may connect to the node's deploy API. With
	// none, any address may. ghost unlock lets in another for a while.
	DeployFrom []string `json:"deploy_from,omitempty"`
	// UpdateChannel is the channel of project releases the node upgrades
	// itself to: stable, the default, testing, or none.
	UpdateChannel string `json:"update_channel,omitempty"`
	// UpdateWindow is when it may restart for one, such as "tue 03:00"
	// each week or "daily 03:00" each day, in UTC, for two hours. It
	// defaults to a weekly night-time slot picked from the node's name.
	UpdateWindow string `json:"update_window,omitempty"`
	// UpdateURLs are where it fetches releases, in order, in place of the
	// project's update feed and its GitHub releases.
	UpdateURLs []string `json:"update_urls,omitempty"`
	// UpdateCA is a file holding a private CA, in PEM, that the node trusts
	// for its update URLs, relative to the secrets folder or absolute. Only
	// the checks' local feed needs one.
	UpdateCA string `json:"update_ca,omitempty"`
}

type health struct {
	Path    string `json:"path"`
	Timeout string `json:"timeout"`
}

// initialize writes ghost.json, and a Makefile that builds a Go app when the
// folder has none, which it reports in makefile. With keys it also makes a
// deploy key, and returns its public key.
func initialize(dir string, keys bool) (publicKey string, makefile bool, err error) {
	err = checkRuntime(dir)
	if err != nil {
		return "", false, exit.Usage(err)
	}
	name := filepath.Join(dir, configName)
	err = os.MkdirAll(filepath.Dir(name), 0700)
	if err != nil {
		return "", false, exit.Usage(fmt.Errorf("create %s: %w", filepath.Dir(configName), err))
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", false, exit.Usage(fmt.Errorf("create %s: %w", configName, err))
	}
	config := appConfig{
		Schema: 1,
		Name:   filepath.Base(dir),
		Health: health{Path: "/health", Timeout: "15s"},
	}
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(config)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		os.Remove(name)
		if writeErr != nil {
			return "", false, writeErr
		}
		return "", false, closeErr
	}
	if keys {
		secrets, err := secretsDir(dir, config)
		if err != nil {
			os.Remove(name)
			return "", false, exit.Failed(err)
		}
		publicKey, err = generateDeployKey(secrets)
		if err != nil {
			os.Remove(name)
			return "", false, exit.Failed(err)
		}
	}
	// A Makefile already there is the app's own, and is left as it is.
	if exists(filepath.Join(dir, makefileName)) {
		return publicKey, false, nil
	}
	err = os.WriteFile(filepath.Join(dir, makefileName), []byte(goMakefile), 0644)
	if err != nil {
		return publicKey, false, err
	}
	return publicKey, true, nil
}

// decodeConfig reads ghost.json into config. A key ghost does not know is
// refused, so that a misspelt or misplaced setting is not quietly ignored.
func decodeConfig(data []byte, config *appConfig) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(config)
	if err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("unexpected data after the settings")
	}
	return nil
}

func findApp(dir string) (string, appConfig, error) {
	var config appConfig
	for {
		data, err := os.ReadFile(filepath.Join(dir, configName))
		if err == nil {
			err = decodeConfig(data, &config)
			if err != nil {
				return "", config, fmt.Errorf("read %s: %w", configName, err)
			}
			if config.Schema != 1 || strings.TrimSpace(config.Name) == "" {
				return "", config, fmt.Errorf("%s requires schema 1 and a nonempty app name", configName)
			}
			if config.Kind != "" {
				err := checkService(dir, config)
				return dir, config, err
			}
			err := checkRuntime(dir)
			if err != nil {
				return "", config, err
			}
			err = checkHelpers(config.Helpers)
			if err != nil {
				return "", config, err
			}
			err = checkRequestLimits(config)
			if err != nil {
				return "", config, err
			}
			err = checkReleaseLimit(config)
			if err != nil {
				return "", config, err
			}
			err = checkVolume(config)
			if err != nil {
				return "", config, err
			}
			return dir, config, nil
		}
		if !os.IsNotExist(err) {
			return "", config, err
		}
		parent := filepath.Dir(dir)
		// The search stops at the root of the repository.
		if parent == dir || exists(filepath.Join(dir, ".git")) {
			return "", config, fmt.Errorf("not inside a GoHost app: no %s found", configName)
		}
		dir = parent
	}
}

// secretsDir returns the folder holding ghost's credentials. They live in
// the operator's config folder, outside any checkout, so that neither an app
// nor a build sees them. The "secrets" setting in ghost.json names another.
func secretsDir(dir string, config appConfig) (string, error) {
	if config.Secrets != "" {
		if filepath.IsAbs(config.Secrets) {
			return filepath.Clean(config.Secrets), nil
		}
		return filepath.Join(dir, config.Secrets), nil
	}
	return operator.Dir()
}

// background reports whether the folder is a background service's or a
// helper's, and not the node's app. Each is deployed to a store of its own
// on the node, with no config, no health path and none of the node's
// settings.
func (config appConfig) background() bool {
	return config.Kind != ""
}

// what names the kind of thing the folder holds, for messages.
func (config appConfig) what() string {
	switch config.Kind {
	case kindService:
		return "background service"
	case kindHelper:
		return "helper"
	}
	return "app"
}

// checkService checks the folder of a background service, which runs beside
// the node's app, or of a helper, which the app runs. Neither has a health
// path or a config: a service gets an empty environment, and a helper the
// one the app gives it.
func checkService(dir string, config appConfig) error {
	if config.Kind != kindService && config.Kind != kindHelper {
		return fmt.Errorf("%s: kind must be %q, %q or left out", configName, kindService, kindHelper)
	}
	err := checkRuntime(dir)
	if err != nil {
		return err
	}
	if len(config.Helpers) != 0 {
		return fmt.Errorf("%s: only the node's app may list helpers", configName)
	}
	if config.MaxRequestBytes != 0 || config.RequestTimeout != "" {
		return fmt.Errorf("%s: only the node's app may set max_request_bytes or request_timeout, as no request reaches a %s", configName, config.Kind)
	}
	err = checkReleaseLimit(config)
	if err != nil {
		return err
	}
	err = checkVolume(config)
	if err != nil {
		return err
	}
	if config.Health.Path != "" {
		return fmt.Errorf("%s: a %s has no health path", configName, config.Kind)
	}
	for _, name := range []string{serviceConfigName, oldServiceConfigName} {
		if exists(filepath.Join(dir, name)) {
			return fmt.Errorf("a %s takes no config, so remove %s", config.Kind, filepath.Join(dir, name))
		}
	}
	return nil
}

// The most an app may ask for in place of the proxy's limits on a request,
// which a node enforces.
const (
	maxRequestBytes   = 8 << 30
	maxRequestTimeout = 3 * time.Hour
)

// checkVolume checks the volume each host names in ghost.json, for an app
// or a background service.
func checkVolume(config appConfig) error {
	for name, host := range config.Hosts {
		if host.Volume == "" {
			continue
		}
		if config.Kind == kindHelper {
			return fmt.Errorf("%s: host %s: a helper names no volume: it uses the volume of the app that runs it", configName, name)
		}
		if !helperName.MatchString(host.Volume) {
			return fmt.Errorf("%s: host %s: volume must be the name of an attached volume, such as \"volume-ghost\"", configName, name)
		}
	}
	return nil
}

// The limits on the size of a release's executable: a node's own, in bytes,
// for an app, a service or a helper, and the most max_release_mb may ask
// for, in MiB, which a node enforces.
const (
	defaultReleaseBytes = 64 << 20
	maxReleaseMB        = 500
)

// checkReleaseLimit checks the limit on the size of its executable that an
// app, a service or a helper asks for in ghost.json.
func checkReleaseLimit(config appConfig) error {
	if config.MaxReleaseMB < 0 || config.MaxReleaseMB > maxReleaseMB {
		return fmt.Errorf("%s: max_release_mb must be a number of MiB up to %d", configName, maxReleaseMB)
	}
	return nil
}

// releaseLimit is the largest executable a node takes from the release of
// config, in bytes.
func releaseLimit(config appConfig) int64 {
	if config.MaxReleaseMB != 0 {
		return config.MaxReleaseMB << 20
	}
	return defaultReleaseBytes
}

// checkRequestLimits checks the limits on a request that an app asks for in
// ghost.json.
func checkRequestLimits(config appConfig) error {
	if config.MaxRequestBytes < 0 || config.MaxRequestBytes > maxRequestBytes {
		return fmt.Errorf("%s: max_request_bytes must be at most %d, which is 8 GiB", configName, int64(maxRequestBytes))
	}
	if config.RequestTimeout == "" {
		return nil
	}
	timeout, err := time.ParseDuration(config.RequestTimeout)
	if err != nil || timeout < time.Second || timeout > maxRequestTimeout {
		return fmt.Errorf("%s: request_timeout must be a length of time between 1s and %s, such as \"1h\"", configName, maxRequestTimeout)
	}
	return nil
}

// checkHelpers checks the helpers an app lists in ghost.json.
func checkHelpers(helpers []string) error {
	if len(helpers) > maxHelpers {
		return fmt.Errorf("%s: an app may list at most %d helpers", configName, maxHelpers)
	}
	seen := map[string]bool{}
	for _, name := range helpers {
		if !helperName.MatchString(name) || seen[name] {
			return fmt.Errorf("%s: helpers must be the names of helpers, each listed once", configName)
		}
		seen[name] = true
	}
	return nil
}

// checkRuntime refuses folders that are part of GoHost itself.
func checkRuntime(dir string) error {
	if exists(filepath.Join(dir, "src", "initramfs.list")) ||
		(filepath.Base(dir) == "gohost" && exists(filepath.Join(filepath.Dir(dir), "src", "initramfs.list"))) {
		return fmt.Errorf("the GoHost runtime and repository root cannot be used as an app")
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
