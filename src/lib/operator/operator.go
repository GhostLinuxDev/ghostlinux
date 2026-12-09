// Package operator says where an operator's credentials live on this
// machine: the deploy key, the roots and key list, and the ingress set. They are kept
// apart from any checkout, so that no build or app folder holds them.
package operator

import (
	"errors"
	"os"
	"path/filepath"
)

// Dir returns the folder holding the operator's credentials:
// $XDG_CONFIG_HOME/ghost, or ~/.config/ghost when that is unset.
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
