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
		if Exists(filepath.Join(parent, ".git")) {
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

// MakePrivateDirs creates and checks each parent before descending into it.
func MakePrivateDirs(dirs ...string) error {
	for _, dir := range dirs {
		err := os.MkdirAll(dir, 0700)
		if err != nil {
			return err
		}
		err = CheckPrivateDir(dir)
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadPrivateKey returns the contents of a private key file after
// checking that Git ignores it, that it and the folders holding it are
// private.
func ReadPrivateKey(path string, directories ...string) ([]byte, error) {
	err := CheckIgnored(path)
	if err != nil {
		return nil, err
	}
	for _, directory := range append(directories, filepath.Dir(path)) {
		err = CheckPrivateDir(directory)
		if err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&^0600 != 0 {
		return nil, fmt.Errorf("%s must be a regular file with mode 0600 or tighter", path)
	}
	return os.ReadFile(path)
}
