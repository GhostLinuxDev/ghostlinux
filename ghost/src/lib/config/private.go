package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// CheckIgnored refuses to use a private key that Git would commit.
// It checks the repository containing the key, if there is one.
func CheckIgnored(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		if exists(filepath.Join(parent, ".git")) {
			cmd := exec.Command("git", "check-ignore", "-q", "--", path)
			cmd.Dir = parent
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("%s must be ignored by Git before ghost can use a private key: %w", path, err)
			}
			return nil
		}
		if filepath.Dir(parent) == parent {
			return nil
		}
	}
}

// CheckPrivateDir refuses path unless it is a directory only its owner can
// read, as a folder of secrets must be.
func CheckPrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("%s must be a directory with mode 0700; run chmod 700 on it", path)
	}
	return nil
}
