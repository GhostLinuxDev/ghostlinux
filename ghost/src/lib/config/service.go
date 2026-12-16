package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// serviceFileName is the app's settings and secrets, relative to its
// folder. ghost sends it with every deploy, and only the app reads it.
const serviceFileName = "secrets/app.env"

// oldServiceFileName is what serviceFileName was called before. ghost
// refuses to deploy while it is there, so that an app is never sent an empty
// config because its file was not renamed.
const oldServiceFileName = "secrets/env"

// maxServiceConfig matches the limit the host enforces.
const maxServiceConfig = 64 << 10

// ReadService returns the service's config, or false when it has none.
// The file holds secrets, so it and its folder must be private, and Git must
// ignore it.
func ReadService(dir string) ([]byte, bool, error) {
	err := refuseOldService(dir)
	if err != nil {
		return nil, false, err
	}
	return readPrivateFile(dir, serviceFileName)
}

// refuseOldService refuses a folder that still has a config under its
// old name.
func refuseOldService(dir string) error {
	old := filepath.Join(dir, oldServiceFileName)
	if !Exists(old) {
		return nil
	}
	return exit.Failed(fmt.Errorf("%s is now %s; run: mv %s %s", oldServiceFileName, serviceFileName, old, filepath.Join(dir, serviceFileName)))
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
		return nil, false, exit.Failed(fmt.Errorf("%s must be a regular file with mode 0600 or tighter; run: chmod 600 %s", path, path))
	}
	err = CheckPrivateDir(filepath.Dir(path))
	if err != nil {
		return nil, false, exit.Failed(err)
	}
	err = CheckIgnored(path)
	if err != nil {
		return nil, false, exit.Failed(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxServiceConfig {
		return nil, false, exit.Usage(fmt.Errorf("%s exceeds 64 KiB", path))
	}
	return data, true, nil
}
