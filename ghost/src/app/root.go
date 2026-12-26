package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// rootOptions are the options of ghost root.
type rootOptions struct {
	// root is the label of the root that signs, in the secrets folder.
	root     string
	rootFile string
}

// signNext signs an edit with the root selected on the command line.
func (options rootOptions) signNext(secrets string, current *keys.List, next keys.List) error {
	signer, err := rootkey.OpenSigning(secrets, current, options.root, options.rootFile)
	if err != nil {
		return err
	}
	return keylist.SignNext(secrets, current, next, signer.Key)
}

// makeRoot signs the initial key list, including any existing deploy key with
// deploy scopes.
func makeRoot(secrets, label string, out io.Writer) error {
	if config.Exists(keylist.Path(secrets)) {
		return fmt.Errorf("%s exists: add another root with ghost root add", keylist.Path(secrets))
	}
	// Validate the deploy key before leaving a root on disk.
	deploy, err := keylist.ReadPublicKey(signing.Path(secrets) + ".pub")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hasDeploy := err == nil
	root, err := rootkey.Create(secrets, label, rootkey.NewPassphrase)
	if err != nil {
		return err
	}
	list := keys.List{Name: keylist.Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: label, Scopes: []string{keys.ScopeRoot}},
	}}
	if hasDeploy {
		list.Keys = append(list.Keys, keys.Entry{Key: deploy, Label: "deploy", Scopes: keys.DeployScopes})
	}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		return err
	}
	_, err = keys.AcceptFirst(envelope, []keys.PublicKey{root.Public()}, keylist.Clock())
	if err != nil {
		return err
	}
	err = keylist.Write(secrets, envelope, false)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Made root %q, %s\n", label, root.Public().Fingerprint())
	fmt.Fprintf(out, "Signed version 1 of the key list in %s\n", keylist.Path(secrets))
	fmt.Fprintln(out, "Keep a copy of the sealed root key offline. Without a root, no list can be changed.")
	return nil
}

// addRoot signs the updated list with the selected existing root.
func addRoot(secrets, label string, options rootOptions, out io.Writer) error {
	_, current, err := keylist.Read(secrets)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(current.Keys, func(e keys.Entry) bool { return e.Label == label }) {
		return fmt.Errorf("the key list already has a key labelled %q", label)
	}
	signer, err := rootkey.OpenSigning(secrets, current, options.root, options.rootFile)
	if err != nil {
		return err
	}
	root, err := rootkey.Create(secrets, label, rootkey.NewPassphrase)
	if err != nil {
		return err
	}
	next := keylist.Next(current)
	next.Keys = append(next.Keys, keys.Entry{Key: root.Public(), Label: label, Scopes: []string{keys.ScopeRoot}})
	err = keylist.SignNext(secrets, current, next, signer.Key)
	if err != nil {
		// The new root is in no list, so it is of no use.
		os.RemoveAll(filepath.Dir(rootkey.Path(secrets, label)))
		return err
	}
	fmt.Fprintf(out, "Made root %q, %s\n", label, root.Public().Fingerprint())
	fmt.Fprintf(out, "Signed version %d of the key list with %q\n", next.Version, signer.Label)
	return nil
}
