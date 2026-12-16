package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployKeyPath is the key that signs releases and identifies ghost to the
// deploy API.
func deployKeyPath(secrets string) string {
	return filepath.Join(secrets, "deploy", "key")
}

// generateDeployKey creates a deploy key and returns its public key. The key
// has no passphrase until ghost passphrase sets one.
func generateDeployKey(secrets string) (string, error) {
	path := deployKeyPath(secrets)
	err := config.CheckIgnored(path)
	if err != nil {
		return "", err
	}
	for _, directory := range []string{secrets, filepath.Dir(path)} {
		err = os.MkdirAll(directory, 0700)
		if err != nil && !os.IsExist(err) {
			return "", err
		}
		err = config.CheckPrivateDir(directory)
		if err != nil {
			return "", err
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	err = writeNewFile(path, private.Seed(), 0600)
	if err != nil {
		return "", err
	}
	encoded := keys.Ed25519Key(public).String()
	err = writeNewFile(path+".pub", []byte(encoded+"\n"), 0644)
	if err != nil {
		os.Remove(path)
		return "", err
	}
	return encoded, nil
}

// deployKey is the passphrase that protects the deploy key.
var deployKey = passphrase.Key{Name: "deploy key", Variable: "GHOST_PASSPHRASE"}

// deployKeys holds keys already opened in this run, by path, so that a
// command asks for the passphrase once.
var deployKeys = map[string]ed25519.PrivateKey{}

// loadDeployKey returns the deploy key. It asks for the passphrase
// of a key that has one.
func loadDeployKey(secrets string) (ed25519.PrivateKey, error) {
	path := deployKeyPath(secrets)
	key, found := deployKeys[path]
	if found {
		return key, nil
	}
	data, err := readDeployKeyFile(secrets)
	if err != nil {
		return nil, err
	}
	seed := data
	if passphrase.IsSealed(data) {
		seed, err = deployKey.Open(data)
		if err != nil {
			return nil, err
		}
	}
	key = ed25519.NewKeyFromSeed(seed)
	deployKeys[path] = key
	return key, nil
}

// readDeployKeyFile returns the contents of the deploy key file, a plain
// seed or a sealed one, after checking that it is private.
func readDeployKeyFile(secrets string) ([]byte, error) {
	path := deployKeyPath(secrets)
	err := config.CheckIgnored(path)
	if err != nil {
		return nil, err
	}
	for _, directory := range []string{secrets, filepath.Dir(path)} {
		err = config.CheckPrivateDir(directory)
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
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) != ed25519.SeedSize && !passphrase.IsSealed(data) {
		return nil, fmt.Errorf("%s is neither an Ed25519 seed nor a deploy key sealed by ghost", path)
	}
	return data, nil
}

// setPassphrase protects the deploy key with a new passphrase, replacing
// any it has. The key itself, and so its public key, does not change. It
// reports whether the key had a passphrase before.
func setPassphrase(secrets string) (bool, error) {
	data, err := readDeployKeyFile(secrets)
	if err != nil {
		return false, err
	}
	seed, sealed := data, passphrase.IsSealed(data)
	if sealed {
		seed, err = deployKey.Open(data)
		if err != nil {
			return sealed, err
		}
	}
	phrase, err := deployKey.Fresh()
	if err != nil {
		return sealed, err
	}
	replacement, err := passphrase.Seal(seed, phrase)
	if err != nil {
		return sealed, err
	}
	return sealed, replaceDeployKey(secrets, replacement)
}

// removePassphrase stores the deploy key without its passphrase. The key
// itself, and so its public key, does not change. It reports whether the key
// had a passphrase.
func removePassphrase(secrets string) (bool, error) {
	data, err := readDeployKeyFile(secrets)
	if err != nil {
		return false, err
	}
	if !passphrase.IsSealed(data) {
		return false, nil
	}
	seed, err := deployKey.Open(data)
	if err != nil {
		return true, err
	}
	return true, replaceDeployKey(secrets, seed)
}

// replaceDeployKey puts contents in the deploy key file in one step.
func replaceDeployKey(secrets string, contents []byte) error {
	path := deployKeyPath(secrets)
	temporary := path + ".new"
	err := writeNewFile(temporary, contents, 0600)
	if err != nil {
		return err
	}
	err = os.Rename(temporary, path)
	if err != nil {
		os.Remove(temporary)
		return err
	}
	delete(deployKeys, path)
	return nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		os.Remove(path)
		if writeErr != nil {
			return writeErr
		}
	}
	return closeErr
}
