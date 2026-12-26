// Package operator locates deploy credentials, roots and the key list outside
// source checkouts.
package operator

import (
	"errors"
	"os"
	"path/filepath"
)

// Dir returns $XDG_CONFIG_HOME/ghost or ~/.config/ghost by default.
func Dir() (string, error) {
	config := os.Getenv("XDG_CONFIG_HOME")
	if filepath.IsAbs(config) {
		return filepath.Join(config, "ghost"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("no home folder to keep ghost's credentials in: set XDG_CONFIG_HOME")
	}
	return filepath.Join(home, ".config", "ghost"), nil
}
