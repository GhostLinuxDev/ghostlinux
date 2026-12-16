package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// ghost root
// new makes the operator's first root and the first key list, add makes
// another root and remove takes one out of the key list. They work in an app
// folder, with its secrets, or anywhere else with the operator's.
func runRoot(subcommand string, args []string, options rootOptions) error {
	dir, err := os.Getwd()
	if err != nil {
		return exit.Failed(err)
	}
	secrets, err := config.SecretsFor(dir)
	if err != nil {
		return exit.Failed(err)
	}
	if len(args) > 1 {
		return exit.Usage(fmt.Errorf("unexpected argument %q", args[1]))
	}
	argument := ""
	if len(args) == 1 {
		argument = args[0]
	}
	out := io.Writer(os.Stdout)
	switch subcommand {
	case "new":
		if argument == "" {
			argument = "root"
		}
		err = makeRoot(secrets, argument, out)
	case "add":
		if argument == "" {
			return exit.Usage(errors.New("ghost root add needs a label for the new root"))
		}
		err = addRoot(secrets, argument, options, out)
	case "remove":
		if argument == "" {
			return exit.Usage(errors.New("ghost root remove needs the root's label or fingerprint"))
		}
		err = removeRoot(secrets, argument, options, out)
	default:
		return exit.Usage(fmt.Errorf("unknown command ghost root %s", subcommand))
	}
	if err != nil {
		return exit.Failed(err)
	}
	return nil
}

// rootOptions are the options of ghost root.
type rootOptions struct {
	// root is the label of the root that signs, in the secrets folder.
	root string
	// rootFile is the path of the root that signs, kept elsewhere, such as
	// on a USB stick.
	rootFile string
}

// makeRoot makes the operator's first root and signs the first version of
// the key list with it, naming the deploy key, if there is one, with the
// scopes of a deploy key.
func makeRoot(secrets, label string, out io.Writer) error {
	if config.Exists(keylist.Path(secrets)) {
		return fmt.Errorf("%s exists: add another root with ghost root add", keylist.Path(secrets))
	}
	// The deploy key is read first, so that a fault in it leaves no root
	// behind.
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

// addRoot makes another root and signs the next version of the list, with
// it added, using the root options name.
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

// removeRoot signs the next version of the list without the root that match
// names, by its label, fingerprint or text.
func removeRoot(secrets, match string, options rootOptions, out io.Writer) error {
	_, current, err := keylist.Read(secrets)
	if err != nil {
		return err
	}
	next := keylist.Next(current)
	removed, err := keylist.Remove(&next, match, true)
	if err != nil {
		return err
	}
	signer, err := rootkey.OpenSigning(secrets, current, options.root, options.rootFile)
	if err != nil {
		return err
	}
	err = keylist.SignNext(secrets, current, next, signer.Key)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Removed %s from version %d of the key list\n", removed.Key.Fingerprint(), next.Version)
	fmt.Fprintf(out, "Nodes stop trusting it once they take this version. Its sealed key is kept: delete it once every node has.\n")
	return nil
}
