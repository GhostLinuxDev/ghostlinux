package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// serviceConfigName is the app's settings and secrets, relative to its
// folder. ghost sends it with every deploy, and only the app reads it.
const serviceConfigName = "secrets/app.env"

// oldServiceConfigName is what serviceConfigName was called before. ghost
// refuses to deploy while it is there, so that an app is never sent an empty
// config because its file was not renamed.
const oldServiceConfigName = "secrets/env"

// maxServiceConfig matches the limit the host enforces.
const maxServiceConfig = 64 << 10

// readServiceConfig returns the service's config, or false when it has none.
// The file holds secrets, so it and its folder must be private, and Git must
// ignore it.
func readServiceConfig(dir string) ([]byte, bool, error) {
	err := refuseOldServiceConfig(dir)
	if err != nil {
		return nil, false, err
	}
	return readPrivateFile(dir, serviceConfigName)
}

// refuseOldServiceConfig refuses a folder that still has a config under its
// old name.
func refuseOldServiceConfig(dir string) error {
	old := filepath.Join(dir, oldServiceConfigName)
	if !exists(old) {
		return nil
	}
	return commandError{3, fmt.Errorf("%s is now %s; run: mv %s %s", oldServiceConfigName, serviceConfigName, old, filepath.Join(dir, serviceConfigName))}
}

// readPrivateFile returns a file of secrets in the app's folder, or false when
// there is none. It and its folder must be private, and Git must ignore it.
func readPrivateFile(dir, name string) ([]byte, bool, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&^0600 != 0 {
		return nil, false, commandError{3, fmt.Errorf("%s must be a regular file with mode 0600 or tighter; run: chmod 600 %s", path, path)}
	}
	err = privateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, false, commandError{3, err}
	}
	err = confirmIgnoredPath(path)
	if err != nil {
		return nil, false, commandError{3, err}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxServiceConfig {
		return nil, false, commandError{2, fmt.Errorf("%s exceeds 64 KiB", path)}
	}
	return data, true, nil
}

// sendConfig sends the service's config to the host, which applies it with
// the next activation. It returns the config and whether the host now has
// one waiting to be applied. A service with no config sends an empty one, so
// that the host holds exactly what the deploy intent names.
func (client *deployClient) sendConfig(ctx context.Context, dir string) ([]byte, bool, error) {
	data, _, err := readServiceConfig(dir)
	if err != nil {
		return nil, false, err
	}
	var reply struct {
		Pending bool `json:"pending"`
	}
	err = client.request(ctx, http.MethodPut, "/v1/config", "application/octet-stream", bytes.NewReader(data), &reply)
	if err != nil {
		return nil, false, err
	}
	return data, reply.Pending, nil
}

// errOldImage means the host gave no one-time value to sign for.
var errOldImage = errors.New("the host runs an image from before signed deploy intents; it needs a new GoHost image")

// authorize returns the request body that activates release with the config
// serviceConfig: a deploy intent for the host's one-time value, signed with
// the deploy key.
func authorize(dir string, config appConfig, nonce, release string, serviceConfig []byte) (intent.Signed, error) {
	if nonce == "" {
		return intent.Signed{}, errOldImage
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return intent.Signed{}, commandError{3, err}
	}
	key, err := loadDeployKey(secrets)
	if err != nil {
		return intent.Signed{}, commandError{3, err}
	}
	return intent.Sign(key, intent.Intent{
		App: config.Name, Kind: config.Kind, Release: release, Config: intent.ConfigHash(serviceConfig), Nonce: nonce,
		HealthPath: config.Health.Path, HealthTimeout: config.Health.Timeout,
	})
}
