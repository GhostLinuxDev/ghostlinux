// Package rootkey keeps the operator's roots: the hybrid keys, sealed with a
// passphrase, that sign the key list. Each is in a folder of its own under
// roots in the secrets folder, or kept elsewhere, such as on a USB stick.
package rootkey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Passphrase asks for the passphrase of a root that signs.
var Passphrase = passphrase.Key{Name: "root key", Variable: "GHOST_ROOT_PASSPHRASE"}

// NewPassphrase asks for the passphrase of a root ghost is making.
var NewPassphrase = passphrase.Key{Name: "new root key", Variable: "GHOST_NEW_ROOT_PASSPHRASE", Made: true}

// validLabel is a root's label, which names its folder.
var validLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Path is the sealed seed of the root with label.
func Path(secrets, label string) string {
	return filepath.Join(secrets, "roots", label, "key")
}

// A Root is an opened root key and its label.
type Root struct {
	Label string
	Key   *keys.HybridKey
}

// OpenSigning opens the root that signs the next version of current: the
// sealed root in file, the root labelled label in the secrets folder, or,
// with neither, the only root in the list that is on this machine.
func OpenSigning(secrets string, current *keys.List, label, file string) (Root, error) {
	if file != "" {
		if label != "" {
			return Root{}, errors.New("name the root with --root or --root-file, not both")
		}
		return openRootFile(current, file)
	}
	if label == "" {
		var here []string
		for _, entry := range current.Keys {
			if slices.Contains(entry.Scopes, keys.ScopeRoot) && config.Exists(Path(secrets, entry.Label)) {
				here = append(here, entry.Label)
			}
		}
		if len(here) != 1 {
			return Root{}, fmt.Errorf("%d roots of the key list are on this machine: name one with --root or --root-file", len(here))
		}
		label = here[0]
	}
	if !validLabel.MatchString(label) {
		return Root{}, fmt.Errorf("invalid root label %q", label)
	}
	path := Path(secrets, label)
	public, err := keylist.ReadPublicKey(path + ".pub")
	if err != nil {
		return Root{}, err
	}
	// Check the root may sign before asking for its passphrase.
	err = current.Allows(public, keys.ScopeRoot, "", keylist.Clock())
	if err != nil {
		return Root{}, fmt.Errorf("root %q cannot sign the key list: %w", label, err)
	}
	data, err := readPrivateKeyFile(path, secrets, filepath.Join(secrets, "roots"))
	if err != nil {
		return Root{}, err
	}
	key, err := openRoot(path, data)
	if err != nil {
		return Root{}, err
	}
	if !key.Public().Equal(public) {
		return Root{}, fmt.Errorf("%s does not match its public key", path)
	}
	return Root{Label: label, Key: key}, nil
}

// maxRootFileSize is more than a sealed root needs.
const maxRootFileSize = 1024

// openRootFile opens a root kept outside the secrets folder. A USB stick's
// file system may not keep modes, so the file is not held to 0600: the
// passphrase protects it, and a root must have one. If its public key is
// beside it, ghost checks the root may sign before asking for the passphrase.
func openRootFile(current *keys.List, path string) (Root, error) {
	err := config.CheckIgnored(path)
	if err != nil {
		return Root{}, err
	}
	public, err := keylist.ReadPublicKey(path + ".pub")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Root{}, err
	}
	if err == nil {
		err = current.Allows(public, keys.ScopeRoot, "", keylist.Clock())
		if err != nil {
			return Root{}, fmt.Errorf("%s cannot sign the key list: %w", path, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return Root{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRootFileSize {
		return Root{}, fmt.Errorf("%s is not a sealed root key", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Root{}, err
	}
	key, err := openRoot(path, data)
	if err != nil {
		return Root{}, err
	}
	if !public.IsZero() && !key.Public().Equal(public) {
		return Root{}, fmt.Errorf("%s does not match its public key", path)
	}
	err = current.Allows(key.Public(), keys.ScopeRoot, "", keylist.Clock())
	if err != nil {
		return Root{}, fmt.Errorf("%s cannot sign the key list: %w", path, err)
	}
	entry, _ := current.Find(key.Public())
	return Root{Label: entry.Label, Key: key}, nil
}

// openRoot asks for the passphrase of the sealed root in data, from path.
func openRoot(path string, data []byte) (*keys.HybridKey, error) {
	if !passphrase.IsSealed(data) {
		return nil, fmt.Errorf("%s has no passphrase, and a root must have one", path)
	}
	seed, err := Passphrase.Open(data)
	if err != nil {
		return nil, err
	}
	return keys.NewHybridKey(seed)
}

// Create makes a hybrid root key, sealed with a new passphrase, and
// writes it and its public key in a folder of its own.
func Create(secrets, label string, sealed passphrase.Key) (*keys.HybridKey, error) {
	if !validLabel.MatchString(label) {
		return nil, fmt.Errorf("invalid root label %q: use up to 32 lowercase letters, digits and dashes", label)
	}
	path := Path(secrets, label)
	err := config.CheckIgnored(path)
	if err != nil {
		return nil, err
	}
	if config.Exists(filepath.Dir(path)) {
		return nil, fmt.Errorf("%s exists", filepath.Dir(path))
	}
	phrase, err := sealed.Fresh()
	if err != nil {
		return nil, err
	}
	for _, directory := range []string{secrets, filepath.Dir(filepath.Dir(path)), filepath.Dir(path)} {
		err = os.MkdirAll(directory, 0700)
		if err != nil {
			return nil, err
		}
		err = config.CheckPrivateDir(directory)
		if err != nil {
			return nil, err
		}
	}
	key, err := keys.GenerateHybridKey()
	if err != nil {
		return nil, err
	}
	sealedSeed, err := passphrase.Seal(key.Seed(), phrase)
	if err != nil {
		return nil, err
	}
	err = signing.WriteNewFile(path, sealedSeed, 0600)
	if err != nil {
		return nil, err
	}
	err = signing.WriteNewFile(path+".pub", []byte(key.Public().String()+"\n"), 0644)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return key, nil
}

// readPrivateKeyFile returns the contents of a private key file after
// checking that Git ignores it, that it and the folders holding it are
// private.
func readPrivateKeyFile(path string, directories ...string) ([]byte, error) {
	err := config.CheckIgnored(path)
	if err != nil {
		return nil, err
	}
	for _, directory := range append(directories, filepath.Dir(path)) {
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
	return os.ReadFile(path)
}
