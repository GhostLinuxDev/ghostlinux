package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// Only the app receives this file on deploy.
const serviceFileName = "secrets/app.env"

// Reject the legacy filename to avoid silently deploying an empty config.
const oldServiceFileName = "secrets/env"

// maxServiceConfig matches the limit the host enforces.
const maxServiceConfig = 64 << 10

// ReadService requires private, Git-ignored config and returns false if absent.
func ReadService(dir string) ([]byte, bool, error) {
	old := filepath.Join(dir, oldServiceFileName)
	if Exists(old) {
		return nil, false, exit.Failed(fmt.Errorf("%s is now %s; run: mv %s %s", oldServiceFileName, serviceFileName, old, filepath.Join(dir, serviceFileName)))
	}
	return readPrivateFile(dir, serviceFileName)
}

// readPrivateFile requires a Git-ignored file in private storage if present.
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
