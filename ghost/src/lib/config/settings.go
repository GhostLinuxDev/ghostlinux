package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// NodeSettings returns the encoded settings for a host: what ghost.json says
// about it, where GoHost sends its events and with what key, from the app's
// gohost.env, and the CA certificates it needs from the secrets folder.
func NodeSettings(secrets, app string, target Host, gohost map[string]string) ([]byte, error) {
	logURL := target.LogURL
	if logURL == "" && !target.Manual {
		logURL = gohost["LOGD_URL"]
	}
	node := settings.Node{App: app, Name: target.Name, LogURL: logURL, Private: target.Private, Debug: target.Debug, RelaxLimits: target.RelaxLimits,
		DeployFrom: target.DeployFrom, UpdateChannel: target.UpdateChannel, UpdateWindow: target.UpdateWindow, UpdateURLs: target.UpdateURLs}
	if target.UpdateCA != "" {
		path := target.UpdateCA
		if !filepath.IsAbs(path) {
			path = filepath.Join(secrets, path)
		}
		ca, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read the update CA: %w", err)
		}
		node.UpdateCA = string(ca)
	}
	node.HTTPS, node.RedirectFrom, node.RedirectPort80 = target.HTTPS, target.RedirectFrom, target.RedirectPort80
	if node.HTTPS == "" {
		host, _, err := net.SplitHostPort(target.Address)
		if err != nil {
			return nil, err
		}
		node.HTTPS = host
	}
	if logURL != "" {
		// Both are optional: a log URL may check no key, and one with a
		// publicly trusted certificate needs no CA.
		ca, err := os.ReadFile(filepath.Join(secrets, "host", "log-ca.pem"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		node.LogKey, node.LogCA = gohost["LOGD_KEY"], string(ca)
	}
	return node.Encode()
}
