// Package config reads an app folder's ghost.json and the files of settings
// and secrets beside it, app.env and gohost.env, and checks them.
package config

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

// KindService marks a background service in ghost.json, in its release
// manifest and in its deploy intents.
const KindService = "service"

// KindHelper marks a helper in the same places: a release a node stores
// among its services and never starts, which an app that lists it in
// "helpers" may run at /helpers/<name>.
const KindHelper = "helper"

// maxHelpers is how many helpers an app may list, which a node enforces.
const maxHelpers = 8

// helperName is the form of a helper's name, which is a service's.
var helperName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// FileName is ghost's config file, relative to the app folder. Its
// presence marks a folder as a GoHost app.
const FileName = "secrets/ghost.json"

// App is an app folder's ghost.json: the app, background service or helper
// the folder holds, and the hosts it is deployed to.
type App struct {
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
	MaxReleaseMB int64           `json:"max_release_mb,omitempty"`
	Health       Health          `json:"health"`
	Hosts        map[string]Host `json:"hosts,omitempty"`
	// Secrets is the folder holding ghost's credentials, relative to the app
	// folder or absolute. It defaults to the operator's config folder,
	// ~/.config/ghost. Find makes it the folder itself, so that a command
	// uses it as it is.
	Secrets string `json:"secrets,omitempty"`
}

// Host is one node. Beside its address, it holds the settings ghost
// enrol gives the node: an image holds none of them.
type Host struct {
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

// Health is the path a node checks a new release of the app on before it
// switches to it, and how long it waits for an answer.
type Health struct {
	Path    string `json:"path"`
	Timeout string `json:"timeout"`
}

// decode reads ghost.json into config. A key ghost does not know is
// refused, so that a misspelt or misplaced setting is not quietly ignored.
func decode(data []byte, app *App) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(app)
	if err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("unexpected data after the settings")
	}
	return nil
}

// Find returns the app folder holding dir, the nearest at or above it with a
// ghost.json, and its checked config, whose Secrets is then the folder of
// ghost's credentials. It stops at the root of the Git repository.
func Find(dir string) (string, App, error) {
	dir, app, err := find(dir)
	if err != nil {
		return "", app, err
	}
	app.Secrets, err = secretsDir(dir, app)
	if err != nil {
		return "", app, exit.Failed(err)
	}
	return dir, app, nil
}

// find returns the app folder holding dir and its checked config.
func find(dir string) (string, App, error) {
	var app App
	for {
		data, err := os.ReadFile(filepath.Join(dir, FileName))
		if err == nil {
			err = decode(data, &app)
			if err != nil {
				return "", app, fmt.Errorf("read %s: %w", FileName, err)
			}
			if app.Schema != 1 || strings.TrimSpace(app.Name) == "" {
				return "", app, fmt.Errorf("%s requires schema 1 and a nonempty app name", FileName)
			}
			if app.Kind != "" {
				err := checkService(dir, app)
				return dir, app, err
			}
			err := CheckRuntime(dir)
			if err != nil {
				return "", app, err
			}
			err = checkHelpers(app.Helpers)
			if err != nil {
				return "", app, err
			}
			err = checkRequestLimits(app)
			if err != nil {
				return "", app, err
			}
			err = checkReleaseLimit(app)
			if err != nil {
				return "", app, err
			}
			err = checkVolume(app)
			if err != nil {
				return "", app, err
			}
			return dir, app, nil
		}
		if !os.IsNotExist(err) {
			return "", app, err
		}
		parent := filepath.Dir(dir)
		// The search stops at the root of the repository.
		if parent == dir || Exists(filepath.Join(dir, ".git")) {
			return "", app, fmt.Errorf("not inside a GoHost app: no %s found", FileName)
		}
		dir = parent
	}
}

// SecretsFor returns the secrets folder of the app dir is in, or the
// operator's when dir is in no app.
func SecretsFor(dir string) (string, error) {
	_, app, err := Find(dir)
	if err == nil {
		return app.Secrets, nil
	}
	return operator.Dir()
}

// secretsDir returns the folder holding ghost's credentials. They live in
// the operator's config folder, outside any checkout, so that neither an app
// nor a build sees them. The "secrets" setting in ghost.json names another.
func secretsDir(dir string, app App) (string, error) {
	if app.Secrets != "" {
		if filepath.IsAbs(app.Secrets) {
			return filepath.Clean(app.Secrets), nil
		}
		return filepath.Join(dir, app.Secrets), nil
	}
	return operator.Dir()
}

// Background reports whether the folder is a background service's or a
// helper's, and not the node's app. Each is deployed to a store of its own
// on the node, with no config, no health path and none of the node's
// settings.
func (app App) Background() bool {
	return app.Kind != ""
}

// What names the kind of thing the folder holds, for messages.
func (app App) What() string {
	switch app.Kind {
	case KindService:
		return "background service"
	case KindHelper:
		return "helper"
	}
	return "app"
}

// checkService checks the folder of a background service, which runs beside
// the node's app, or of a helper, which the app runs. Neither has a health
// path or a config: a service gets an empty environment, and a helper the
// one the app gives it.
func checkService(dir string, app App) error {
	if app.Kind != KindService && app.Kind != KindHelper {
		return fmt.Errorf("%s: kind must be %q, %q or left out", FileName, KindService, KindHelper)
	}
	err := CheckRuntime(dir)
	if err != nil {
		return err
	}
	if len(app.Helpers) != 0 {
		return fmt.Errorf("%s: only the node's app may list helpers", FileName)
	}
	if app.MaxRequestBytes != 0 || app.RequestTimeout != "" {
		return fmt.Errorf("%s: only the node's app may set max_request_bytes or request_timeout, as no request reaches a %s", FileName, app.Kind)
	}
	err = checkReleaseLimit(app)
	if err != nil {
		return err
	}
	err = checkVolume(app)
	if err != nil {
		return err
	}
	if app.Health.Path != "" {
		return fmt.Errorf("%s: a %s has no health path", FileName, app.Kind)
	}
	for _, name := range []string{serviceFileName, oldServiceFileName} {
		if Exists(filepath.Join(dir, name)) {
			return fmt.Errorf("a %s takes no config, so remove %s", app.Kind, filepath.Join(dir, name))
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
func checkVolume(app App) error {
	for name, host := range app.Hosts {
		if host.Volume == "" {
			continue
		}
		if app.Kind == KindHelper {
			return fmt.Errorf("%s: host %s: a helper names no volume: it uses the volume of the app that runs it", FileName, name)
		}
		if !helperName.MatchString(host.Volume) {
			return fmt.Errorf("%s: host %s: volume must be the name of an attached volume, such as \"volume-ghost\"", FileName, name)
		}
	}
	return nil
}

// The limits on the size of a release's executable: a node's own, in bytes,
// for an app, a service or a helper, and the most max_release_mb may ask
// for, in MiB, which a node enforces.
const (
	defaultReleaseBytes = 64 << 20
	MaxReleaseMB        = 500
)

// checkReleaseLimit checks the limit on the size of its executable that an
// app, a service or a helper asks for in ghost.json.
func checkReleaseLimit(app App) error {
	if app.MaxReleaseMB < 0 || app.MaxReleaseMB > MaxReleaseMB {
		return fmt.Errorf("%s: max_release_mb must be a number of MiB up to %d", FileName, MaxReleaseMB)
	}
	return nil
}

// ReleaseLimit is the largest executable a node takes from the release of
// config, in bytes.
func ReleaseLimit(app App) int64 {
	if app.MaxReleaseMB != 0 {
		return app.MaxReleaseMB << 20
	}
	return defaultReleaseBytes
}

// checkRequestLimits checks the limits on a request that an app asks for in
// ghost.json.
func checkRequestLimits(app App) error {
	if app.MaxRequestBytes < 0 || app.MaxRequestBytes > maxRequestBytes {
		return fmt.Errorf("%s: max_request_bytes must be at most %d, which is 8 GiB", FileName, int64(maxRequestBytes))
	}
	if app.RequestTimeout == "" {
		return nil
	}
	timeout, err := time.ParseDuration(app.RequestTimeout)
	if err != nil || timeout < time.Second || timeout > maxRequestTimeout {
		return fmt.Errorf("%s: request_timeout must be a length of time between 1s and %s, such as \"1h\"", FileName, maxRequestTimeout)
	}
	return nil
}

// checkHelpers checks the helpers an app lists in ghost.json.
func checkHelpers(helpers []string) error {
	if len(helpers) > maxHelpers {
		return fmt.Errorf("%s: an app may list at most %d helpers", FileName, maxHelpers)
	}
	seen := map[string]bool{}
	for _, name := range helpers {
		if !helperName.MatchString(name) || seen[name] {
			return fmt.Errorf("%s: helpers must be the names of helpers, each listed once", FileName)
		}
		seen[name] = true
	}
	return nil
}

// CheckRuntime refuses folders that are part of GoHost itself.
func CheckRuntime(dir string) error {
	if Exists(filepath.Join(dir, "src", "initramfs.list")) ||
		(filepath.Base(dir) == "gohost" && Exists(filepath.Join(filepath.Dir(dir), "src", "initramfs.list"))) {
		return fmt.Errorf("the GoHost runtime and repository root cannot be used as an app")
	}
	return nil
}

// Exists reports whether there is a file or folder at path.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
