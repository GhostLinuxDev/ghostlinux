// Package release identifies executables and verifies release manifests, channels
// and maintainer lists. Manifest and channel signers require release scope.
package release

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// OfExecutable hashes the running executable with SHA-256. slog duplicates this to
// avoid external dependencies.
func OfExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		// The plain HTTP boot check runs without /proc mounted.
		path = os.Args[0]
	}
	executable, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer executable.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, executable)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
