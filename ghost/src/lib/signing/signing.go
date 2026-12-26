// Package signing keeps ghost's deploy key, the Ed25519 key that signs
// releases and intents and identifies ghost to the deploy API, in the
// secrets folder, sealed with a passphrase if the operator sets one.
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

// Generate creates a deploy key and returns its public key. The key has no
// passphrase until ghost passphrase sets one.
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

// opened holds keys already opened in this run, by path, so that a
// command asks for the passphrase once.
var opened = map[string]ed25519.PrivateKey{}

// Load returns the deploy key. It asks for the passphrase of a key that has
// one.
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

// readSeed opens the deploy key and reports whether it was sealed.
func readSeed(secrets string) ([]byte, bool, error) {
	path := Path(secrets)
	data, err := config.ReadPrivateKey(path, secrets)
	if err != nil {
		return nil, false, err
	}
	if passphrase.IsSealed(data) {
		seed, err := Passphrase.Open(data)
		return seed, true, err
	}
	if len(data) != ed25519.SeedSize {
		return nil, false, fmt.Errorf("%s is neither an Ed25519 seed nor a deploy key sealed by ghost", path)
	}
	return data, false, nil
}

// SetPassphrase protects the deploy key with a new passphrase, replacing
// any it has. The key itself, and so its public key, does not change. It
// reports whether the key had a passphrase before.
func SetPassphrase(secrets string) (bool, error) {
	seed, sealed, err := readSeed(secrets)
	if err != nil {
		return sealed, err
	}
	phrase, err := Passphrase.Fresh()
	if err != nil {
		return sealed, err
	}
	replacement, err := passphrase.Seal(seed, phrase)
	if err != nil {
		return sealed, err
	}
	return sealed, replace(secrets, replacement)
}

// RemovePassphrase stores the deploy key without its passphrase. The key
// itself, and so its public key, does not change. It reports whether the key
// had a passphrase.
func RemovePassphrase(secrets string) (bool, error) {
	seed, sealed, err := readSeed(secrets)
	if err != nil || !sealed {
		return sealed, err
	}
	return true, replace(secrets, seed)
}

// replace puts contents in the deploy key file in one step.
func replace(secrets string, contents []byte) error {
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

// WriteNewFile writes a key file, or another file kept with keys, that must
// not exist yet, and removes it again if the write fails.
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
