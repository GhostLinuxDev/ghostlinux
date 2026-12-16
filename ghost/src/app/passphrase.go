package app

import (
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
)

// ghost passphrase
// Sets or changes the passphrase on the deploy key, or with remove takes it
// off.
func runPassphrase(secrets string, remove bool) error {
	if remove {
		return unprotectDeployKey(secrets)
	}
	return protectDeployKey(secrets)
}

// protectDeployKey sets or changes the passphrase on the deploy key.
func protectDeployKey(secrets string) error {
	changed, err := signing.SetPassphrase(secrets)
	if err != nil {
		return exit.Failed(err)
	}
	if changed {
		fmt.Println("Changed the passphrase on the deploy key.")
		return nil
	}
	fmt.Println("The deploy key now needs a passphrase. The public key is unchanged.")
	fmt.Println("Copies of the old key file, such as in backups, still work without one.")
	return nil
}

// unprotectDeployKey removes the passphrase from the deploy key.
func unprotectDeployKey(secrets string) error {
	removed, err := signing.RemovePassphrase(secrets)
	if err != nil {
		return exit.Failed(err)
	}
	if !removed {
		fmt.Println("The deploy key has no passphrase.")
		return nil
	}
	fmt.Println("The deploy key no longer needs a passphrase. The public key is unchanged.")
	fmt.Println("Anyone with a copy of the key file can now deploy to your hosts.")
	return nil
}
