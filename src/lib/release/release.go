// Package release names the release a program is, and reads the signed
// files of the project's releases of the kernel and GoHost: each release's
// manifest, the channel files that point at a release, and the maintainer
// list. A manifest or channel file is trusted only if the node's keyring lets
// its signer sign releases: a key in a list the node took, under a root the
// node was given with the release scope.
package release

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// OfExecutable returns the SHA-256 of this process's executable, which is the
// name GoHost gives the release. slog has its own copy, as it imports only the
// standard library.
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
