package signing

import (
	"errors"
	"fmt"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
)

// Only the macOS CLI installs a store. Root keys never use this package to open a key.
var store interface {
	get(sealed []byte) (string, error)
	save(sealed []byte, phrase string) error
	delete(sealed []byte) error
}

func openDeploy(sealed []byte) ([]byte, error) {
	if keychainEnabled() && os.Getenv(Passphrase.Variable) == "" {
		phrase, err := store.get(sealed)
		if err == nil && phrase != "" {
			var seed []byte
			seed, err = passphrase.Unseal(sealed, phrase)
			if err == nil {
				return seed, nil
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "ghost: unable to use the saved deploy passphrase, trying the terminal")
		}
	}
	return Passphrase.Open(sealed)
}

func sealedDeploy(secrets string) ([]byte, error) {
	if !keychainEnabled() {
		return nil, errors.New("Keychain is available only on macOS with Keychain access enabled")
	}
	data, err := config.ReadPrivateKey(Path(secrets), secrets)
	if err != nil {
		return nil, err
	}
	if !passphrase.IsSealed(data) {
		return nil, errors.New("set a deploy key passphrase with ghost passphrase first")
	}
	return data, nil
}

// Remember always verifies the supplied passphrase independently of any saved copy.
func Remember(secrets string) error {
	data, err := sealedDeploy(secrets)
	if err != nil {
		return err
	}
	phrase := os.Getenv(Passphrase.Variable)
	if phrase == "" {
		phrase, err = passphrase.Ask("Passphrase for the deploy key: ")
		if err != nil {
			return err
		}
	}
	if _, err = passphrase.Unseal(data, phrase); err != nil {
		return err
	}
	return store.save(data, phrase)
}

// Forget removes only the saved passphrase.
func Forget(secrets string) error {
	data, err := sealedDeploy(secrets)
	if err != nil {
		return err
	}
	return store.delete(data)
}

func keychainEnabled() bool { return store != nil && os.Getenv("GHOST_NO_KEYCHAIN") != "1" }
