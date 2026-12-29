// Package signing manages the deploy key used for releases, intents and deploy API
// authentication.
package signing

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Path returns the file holding the deploy key.
func Path(secrets string) string {
	return filepath.Join(secrets, "deploy", "key")
}

// Generate returns the new deploy key's public key. Use ghost passphrase to
// encrypt the private key.
func Generate(secrets string) (string, error) {
	path := Path(secrets)
	err := config.CheckIgnored(path)
	if err != nil {
		return "", err
	}
	err = config.MakePrivateDirs(secrets, filepath.Dir(path))
	if err != nil {
		return "", err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	encoded := keys.Ed25519Key(public).String()
	err = WriteKeyPair(path, private.Seed(), encoded)
	if err != nil {
		return "", err
	}
	return encoded, nil
}

// Passphrase is how ghost asks for the deploy key's passphrase.
var Passphrase = passphrase.Key{Name: "deploy key", Variable: "GHOST_PASSPHRASE"}

// Cache by path to prompt once per command.
var opened = map[string]ed25519.PrivateKey{}

// Load prompts only for encrypted deploy keys.
func Load(secrets string) (ed25519.PrivateKey, error) {
	path := Path(secrets)
	key, found := opened[path]
	if found {
		return key, nil
	}
	seed, _, err := readSeed(secrets)
	if err != nil {
		return nil, err
	}
	key = ed25519.NewKeyFromSeed(seed)
	opened[path] = key
	return key, nil
}

// readSeed opens the deploy key and returns the sealed file too, if encrypted.
func readSeed(secrets string) ([]byte, []byte, error) {
	path := Path(secrets)
	data, err := config.ReadPrivateKey(path, secrets)
	if err != nil {
		return nil, nil, err
	}
	if passphrase.IsSealed(data) {
		seed, err := openDeploy(data)
		return seed, data, err
	}
	if len(data) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("%s is neither an Ed25519 seed nor a deploy key sealed by ghost", path)
	}
	return data, nil, nil
}

// SetPassphrase changes protection without rotating the key and reports whether it
// was protected before.
func SetPassphrase(secrets string) (bool, error) {
	seed, sealed, err := readSeed(secrets)
	if err != nil {
		return sealed != nil, err
	}
	phrase, err := Passphrase.Fresh()
	if err != nil {
		return sealed != nil, err
	}
	replacement, err := passphrase.Seal(seed, phrase)
	if err != nil {
		return sealed != nil, err
	}
	return sealed != nil, replace(secrets, sealed, replacement)
}

// RemovePassphrase preserves the key and reports whether it was protected.
func RemovePassphrase(secrets string) (bool, error) {
	seed, sealed, err := readSeed(secrets)
	if err != nil || sealed == nil {
		return sealed != nil, err
	}
	return true, replace(secrets, sealed, seed)
}

// replace puts contents in the deploy key file in one step.
func replace(secrets string, sealed, contents []byte) error {
	// Forget first so a failed deletion can be retried using the old file.
	if sealed != nil && keychainEnabled() {
		if err := store.delete(sealed); err != nil {
			return fmt.Errorf("could not clear the old deploy passphrase: %w", err)
		}
	}
	path := Path(secrets)
	err := ReplaceFile(path, contents, 0600)
	if err == nil {
		delete(opened, path)
	}
	return err
}

// WriteKeyPair creates both key files, undoing the first write if the second fails.
func WriteKeyPair(path string, seed []byte, public string) error {
	err := WriteNewFile(path, seed, 0600)
	if err != nil {
		return err
	}
	err = WriteNewFile(path+".pub", []byte(public+"\n"), 0644)
	if err != nil {
		os.Remove(path)
	}
	return err
}

// ReplaceFile publishes a complete file without overwriting a pending write.
func ReplaceFile(path string, data []byte, mode os.FileMode) error {
	temporary := path + ".new"
	err := WriteNewFile(temporary, data, mode)
	if err != nil {
		return err
	}
	err = os.Rename(temporary, path)
	if err != nil {
		os.Remove(temporary)
	}
	return err
}

// WriteNewFile requires a new path and removes partial writes on failure.
func WriteNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	err = cmp.Or(writeErr, f.Close())
	if err != nil {
		os.Remove(path)
	}
	return err
}
