package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployKeyPath is the key that signs releases and identifies ghost to the
// deploy API.
func deployKeyPath(secrets string) string {
	return filepath.Join(secrets, "deploy", "key")
}

// confirmIgnoredPath refuses to use a private key that Git would commit.
// It checks the repository containing the key, if there is one.
func confirmIgnoredPath(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		if exists(filepath.Join(parent, ".git")) {
			cmd := exec.Command("git", "check-ignore", "-q", "--", path)
			cmd.Dir = parent
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("Git must ignore %s before ghost can use a private key: %w", path, err)
			}
			return nil
		}
		if filepath.Dir(parent) == parent {
			return nil
		}
	}
}

func privateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("%s must be a directory with mode 0700; run chmod 700 on it", path)
	}
	return nil
}

// generateDeployKey creates a deploy key and returns its public key. The key
// has no passphrase until ghost passphrase sets one.
func generateDeployKey(secrets string) (string, error) {
	path := deployKeyPath(secrets)
	err := confirmIgnoredPath(path)
	if err != nil {
		return "", err
	}
	for _, directory := range []string{secrets, filepath.Dir(path)} {
		err = os.MkdirAll(directory, 0700)
		if err != nil && !os.IsExist(err) {
			return "", err
		}
		err = privateDirectory(directory)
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
	if isSealed(data) {
		seed, err = deployKey.open(data)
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
	err := confirmIgnoredPath(path)
	if err != nil {
		return nil, err
	}
	for _, directory := range []string{secrets, filepath.Dir(path)} {
		err = privateDirectory(directory)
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
	if len(data) != ed25519.SeedSize && !isSealed(data) {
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
	seed, sealed := data, isSealed(data)
	if sealed {
		seed, err = deployKey.open(data)
		if err != nil {
			return sealed, err
		}
	}
	passphrase, err := deployKey.fresh()
	if err != nil {
		return sealed, err
	}
	replacement, err := sealSeed(seed, passphrase)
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
	if !isSealed(data) {
		return false, nil
	}
	seed, err := deployKey.open(data)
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
