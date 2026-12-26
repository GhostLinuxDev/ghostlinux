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
