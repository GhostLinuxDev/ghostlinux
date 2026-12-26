package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// keyArgument resolves the credentials and optional argument shared by root and keys.
func keyArgument(args []string) (string, string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", "", exit.Failed(err)
	}
	secrets, err := config.SecretsFor(dir)
	if err != nil {
		return "", "", exit.Failed(err)
	}
	if len(args) > 1 {
		return "", "", exit.Usage(fmt.Errorf("unexpected argument %q", args[1]))
	}
	argument := ""
	if len(args) == 1 {
		argument = args[0]
	}
	return secrets, argument, nil
}

// ghost keys
// With no subcommand it prints the key list, add signs a new version with a
// key added and remove one with a key taken out. They work in an app folder,
// with its secrets, or anywhere else with the operator's.
func runKeys(subcommand string, args []string, options keysOptions) error {
	secrets, argument, err := keyArgument(args)
	if err != nil {
		return err
	}
	out := io.Writer(os.Stdout)
	switch subcommand {
	case "":
		if argument != "" {
			return exit.Usage(fmt.Errorf("unexpected argument %q", argument))
		}
		err = showKeys(secrets, options.asJSON, out)
	case "add":
		if argument == "" {
			return exit.Usage(errors.New("ghost keys add needs a key, or a file holding one"))
		}
		err = addKey(secrets, argument, options, out)
	case "remove":
		if argument == "" {
			return exit.Usage(errors.New("ghost keys remove needs a key's label or fingerprint"))
		}
		err = removeKey(secrets, argument, options.rootOptions, false, out)
	default:
		return exit.Usage(fmt.Errorf("unknown command ghost keys %s", subcommand))
	}
	if err != nil {
		return exit.Failed(err)
	}
	return nil
}

// keysOptions are the options of ghost keys.
type keysOptions struct {
	rootOptions
	label   string
	scopes  string
	apps    string
	expires string
	asJSON  bool
}

// showKeys prints the key list.
func showKeys(secrets string, asJSON bool, out io.Writer) error {
	_, list, err := keylist.Read(secrets)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(out).Encode(list)
	}
	fmt.Fprintf(out, "Version %d of the %s key list\n", list.Version, list.Name)
	for _, entry := range list.Keys {
		label := entry.Label
		if label == "" {
			label = "-"
		}
		line := fmt.Sprintf("  %-12s %s  %s", label, entry.Key.Fingerprint(), strings.Join(entry.Scopes, ","))
		if len(entry.Apps) != 0 {
			line += " apps " + strings.Join(entry.Apps, ",")
		}
		if !entry.Expires.IsZero() {
			line += " until " + entry.Expires.UTC().Format(time.DateOnly)
		}
		fmt.Fprintln(out, line)
	}
	return nil
}

// addKey signs the next version of the list with key added.
func addKey(secrets, text string, options keysOptions, out io.Writer) error {
	key, err := readKeyArgument(text)
	if err != nil {
		return err
	}
	entry := keys.Entry{Key: key, Label: options.label, Scopes: keys.DeployScopes}
	if options.scopes != "" {
		entry.Scopes = splitList(options.scopes)
	}
	if slices.Contains(entry.Scopes, keys.ScopeRoot) {
		return errors.New("add a root with ghost root add, which makes it")
	}
	entry.Apps = splitList(options.apps)
	if options.expires != "" {
		entry.Expires, err = time.Parse(time.DateOnly, options.expires)
		if err != nil {
			return fmt.Errorf("--expires takes a date such as 2027-12-31: %w", err)
		}
		if !entry.Expires.After(keylist.Clock()) {
			return errors.New("--expires is not in the future")
		}
	}
	_, current, err := keylist.Read(secrets)
	if err != nil {
		return err
	}
	_, found := current.Find(key)
	if found {
		return fmt.Errorf("%s is already in the key list", key.Fingerprint())
	}
	if entry.Label != "" && slices.ContainsFunc(current.Keys, func(e keys.Entry) bool { return e.Label == entry.Label }) {
		return fmt.Errorf("the key list already has a key labelled %q", entry.Label)
	}
	next := keylist.Next(current)
	next.Keys = append(next.Keys, entry)
	err = next.Validate()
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
	fmt.Fprintf(out, "Added %s to version %d of the key list\n", key.Fingerprint(), next.Version)
	return nil
}

// removeKey signs the next version of the list without the key that match
// names, by its label, fingerprint or text. A root is removed with ghost root
// remove.
func removeKey(secrets, match string, options rootOptions, root bool, out io.Writer) error {
	_, current, err := keylist.Read(secrets)
	if err != nil {
		return err
	}
	next := keylist.Next(current)
	removed, err := keylist.Remove(&next, match, root)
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
	if root {
		fmt.Fprintf(out, "Nodes stop trusting it once they take this version. Its sealed key is kept: delete it once every node has.\n")
	}
	return nil
}

// readKeyArgument reads a public key given as algorithm:hex or as the path of
// a file holding one.
func readKeyArgument(text string) (keys.PublicKey, error) {
	key, err := keys.ParsePublicKey(text)
	if err == nil {
		return key, nil
	}
	if !config.Exists(text) {
		return keys.PublicKey{}, fmt.Errorf("%q is neither a key written as algorithm:hex nor a file holding one", text)
	}
	return keylist.ReadPublicKey(text)
}

// splitList reads a list separated by commas.
func splitList(text string) []string {
	var list []string
	for _, item := range strings.Split(text, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			list = append(list, item)
		}
	}
	return list
}
