// Package config reads and validates ghost.json, app.env and gohost.env.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// KindService identifies a background service.
const KindService = apprelease.KindService

// KindHelper identifies an executable mounted at /helpers/<name> for apps that
// list it. Nodes store helpers as services without starting them.
const KindHelper = apprelease.KindHelper

// FileName marks the app root.
const FileName = "secrets/ghost.json"

// App describes a deployable workload and its hosts in ghost.json.
type App struct {
	Schema int    `json:"schema"`
	Name   string `json:"name"`
	// Kind is empty for apps, "service" for background services without a port
	// or "helper" for executables run by apps.
	Kind string `json:"kind,omitempty"`
	// Only apps may list helpers. Each helper deploys separately.
	Helpers []string `json:"helpers,omitempty"`
	// Apps may raise the proxy defaults (100 MiB, 5 minutes for the body and
	// 10 for the response) within node limits.
	MaxRequestBytes int64  `json:"max_request_bytes,omitempty"`
	RequestTimeout  string `json:"request_timeout,omitempty"`
	// MaxReleaseMB requests a higher limit than the default 64 MiB.
	MaxReleaseMB int64           `json:"max_release_mb,omitempty"`
	Health       Health          `json:"health"`
	Hosts        map[string]Host `json:"hosts,omitempty"`
	// Secrets defaults to ~/.config/ghost. Find resolves relative paths
	// against the app directory.
	Secrets string `json:"secrets,omitempty"`
}

// Host holds the address and settings sent at enrolment.
type Host struct {
	Address string `json:"address"`
	Manual  bool   `json:"manual,omitempty"`
	// HTTPS defaults to the Address hostname. IPs require an explicit name.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom lists hostnames to redirect to HTTPS.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// RedirectPort80 supports legacy links. ACME uses port 443.
	RedirectPort80 bool `json:"redirect_port_80,omitempty"`
	// Name is the node's Linux hostname and its name on events.
	Name string `json:"name,omitempty"`
	// LogURL is where GoHost on the node posts its events.
	LogURL string `json:"log_url,omitempty"`
	// Private sets the second interface's CIDR, e.g. 10.131.0.7/16.
	Private string `json:"private,omitempty"`
	// Volume names the host's provider volume mounted at /data. Only the
	// release may write to it. Helpers share the app's volume.
	Volume string `json:"volume,omitempty"`
	// Debug logs every request on the node.
	Debug bool `json:"debug,omitempty"`
	// RelaxLimits disables deploy API limits for checks only.
	RelaxLimits bool `json:"relax_limits,omitempty"`
	// DeployFrom permits listed IPv4 addresses or networks, or all if empty.
	// ghost unlock grants temporary exceptions.
	DeployFrom []string `json:"deploy_from,omitempty"`
	// UpdateChannel selects stable (default), testing or none.
	UpdateChannel string `json:"update_channel,omitempty"`
	// UpdateWindow starts a two-hour UTC restart window, e.g. "tue 03:00" or
	// "daily 03:00". The default weekly slot depends on the node name.
	UpdateWindow string `json:"update_window,omitempty"`
	// UpdateURLs replaces the project feed and GitHub with ordered sources.
	UpdateURLs []string `json:"update_urls,omitempty"`
	// UpdateCA names a PEM file, absolute or relative to Secrets.
	UpdateCA string `json:"update_ca,omitempty"`
}

// Health defines the pre-activation check path and timeout.
type Health struct {
	Path    string `json:"path"`
	Timeout string `json:"timeout"`
}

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

// Find searches up to the Git root for the nearest ghost.json, validates it and
// resolves Secrets.
func Find(dir string) (string, App, error) {
	var app App
	for {
		data, err := os.ReadFile(filepath.Join(dir, FileName))
		if err == nil {
			err = decode(data, &app)
			if err != nil {
				return "", app, fmt.Errorf("read %s: %w", FileName, err)
			}
			err = app.validate(dir)
			if err != nil {
				return "", app, err
			}
			app.Secrets, err = secretsDir(dir, app)
			if err != nil {
				return "", app, exit.Failed(err)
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

// SecretsFor uses the operator's secrets folder outside apps.
func SecretsFor(dir string) (string, error) {
	_, app, err := Find(dir)
	if err == nil {
		return app.Secrets, nil
	}
	return operator.Dir()
}

// Keep credentials outside the checkout by default so builds cannot see them.
func secretsDir(dir string, app App) (string, error) {
	if app.Secrets != "" {
		if filepath.IsAbs(app.Secrets) {
			return filepath.Clean(app.Secrets), nil
		}
		return filepath.Join(dir, app.Secrets), nil
	}
	return operator.Dir()
}

// Background identifies services and helpers, which use separate stores without
// app config, health paths or node settings.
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

// validate checks the app, service or helper before resolving its credentials.
func (app App) validate(dir string) error {
	if app.Schema != 1 || strings.TrimSpace(app.Name) == "" {
		return fmt.Errorf("%s requires schema 1 and a nonempty app name", FileName)
	}
	if app.Background() && app.Kind != KindService && app.Kind != KindHelper {
		return fmt.Errorf("%s: kind must be %q, %q or left out", FileName, KindService, KindHelper)
	}
	err := CheckRuntime(dir)
	if err != nil {
		return err
	}
	if err := apprelease.CheckHelpers(app.Kind, app.Helpers); err != nil {
		return fmt.Errorf("%s: %w", FileName, err)
	}
	if app.Background() && (app.MaxRequestBytes != 0 || app.RequestTimeout != "") {
		return fmt.Errorf("%s: only the node's app may set max_request_bytes or request_timeout, as no request reaches a %s", FileName, app.Kind)
	}
	if _, err := apprelease.AppLimits(app.Kind, app.MaxRequestBytes, app.RequestTimeout); err != nil {
		return fmt.Errorf("%s: %w", FileName, err)
	}
	if _, err := apprelease.ReleaseLimit(app.MaxReleaseMB); err != nil {
		return fmt.Errorf("%s: %w", FileName, err)
	}
	for name, host := range app.Hosts {
		if err := apprelease.CheckVolume(app.Kind, host.Volume); err != nil {
			return fmt.Errorf("%s: host %s: %w", FileName, name, err)
		}
	}
	if !app.Background() {
		return nil
	}
	// Services and helpers have neither a health path nor a config.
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

const MaxReleaseMB = apprelease.MaxReleaseMB

// ReleaseLimit returns the executable limit for a checked app, in bytes.
func ReleaseLimit(app App) int64 {
	limit, _ := apprelease.ReleaseLimit(app.MaxReleaseMB)
	return limit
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
