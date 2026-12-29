package app

import (
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
)

func runPassphrase(secrets string, remove bool) error {
	change := signing.SetPassphrase
	if remove {
		change = signing.RemovePassphrase
	}
	wasSealed, err := change(secrets)
	if err != nil {
		return exit.Failed(err)
	}
	switch {
	case remove && !wasSealed:
		fmt.Println("The deploy key has no passphrase.")
	case remove:
		fmt.Println("The deploy key no longer needs a passphrase. The public key is unchanged.")
		fmt.Println("Anyone with a copy of the key file can now deploy to your hosts.")
	case wasSealed:
		fmt.Println("Changed the passphrase on the deploy key.")
	default:
		fmt.Println("The deploy key now needs a passphrase. The public key is unchanged.")
		fmt.Println("Copies of the old key file, such as in backups, still work without one.")
	}
	return nil
}

func runKeychain(secrets string, remember bool) error {
	if remember {
		if err := signing.Remember(secrets); err != nil {
			return exit.Failed(err)
		}
		fmt.Println("Saved the deploy key passphrase in macOS Keychain.")
	} else {
		if err := signing.Forget(secrets); err != nil {
			return exit.Failed(err)
		}
		fmt.Println("The deploy key passphrase is no longer saved in macOS Keychain.")
	}
	return nil
}
