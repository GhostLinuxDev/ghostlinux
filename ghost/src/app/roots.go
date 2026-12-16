package app

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// operatorList names the operator's key list. A node is given it, and its
// roots, when it is enrolled.
const operatorList = "operator"

var rootKey = passphrase.Key{Name: "root key", Variable: "GHOST_ROOT_PASSPHRASE"}

// newRootKey asks for the passphrase of a root ghost is making.
var newRootKey = passphrase.Key{Name: "new root key", Variable: "GHOST_NEW_ROOT_PASSPHRASE", Made: true}

// validLabel is a root's label, which names its folder.
var validLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// rootKeyPath is the sealed seed of the root with label.
func rootKeyPath(secrets, label string) string {
	return filepath.Join(secrets, "roots", label, "key")
}

// keyListPath is the signed key list, the latest version ghost signed.
func keyListPath(secrets string) string {
	return filepath.Join(secrets, "keys", operatorList+".json")
}

// keyOptions are the options of ghost root and ghost keys.
type keyOptions struct {
	// root is the label of the root that signs, in the secrets folder.
	root string
	// rootFile is the path of the root that signs, kept elsewhere, such as
	// on a USB stick.
	rootFile string
	label    string
	scopes   string
	apps     string
	expires  string
	asJSON   bool
}

// keyClock is the time keys expire against. Tests replace it.
var keyClock = time.Now

// makeRoot makes the operator's first root and signs the first version of
// the key list with it, naming the deploy key, if there is one, with the
// scopes of a deploy key.
func makeRoot(secrets, label string, out io.Writer) error {
	if exists(keyListPath(secrets)) {
		return fmt.Errorf("%s exists: add another root with ghost root add", keyListPath(secrets))
	}
	// The deploy key is read first, so that a fault in it leaves no root
	// behind.
	deploy, err := readPublicKeyFile(signing.Path(secrets) + ".pub")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hasDeploy := err == nil
	root, err := createRoot(secrets, label, newRootKey)
	if err != nil {
		return err
	}
	list := keys.List{Name: operatorList, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: label, Scopes: []string{keys.ScopeRoot}},
	}}
	if hasDeploy {
		list.Keys = append(list.Keys, keys.Entry{Key: deploy, Label: "deploy", Scopes: keys.DeployScopes})
	}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		return err
	}
	_, err = keys.AcceptFirst(envelope, []keys.PublicKey{root.Public()}, keyClock())
	if err != nil {
		return err
	}
	err = writeKeyList(secrets, envelope, false)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Made root %q, %s\n", label, root.Public().Fingerprint())
	fmt.Fprintf(out, "Signed version 1 of the key list in %s\n", keyListPath(secrets))
	fmt.Fprintln(out, "Keep a copy of the sealed root key offline. Without a root, no list can be changed.")
	return nil
}

// addRoot makes another root and signs the next version of the list, with
// it added, using the root options name.
func addRoot(secrets, label string, options keyOptions, out io.Writer) error {
	current, err := readOwnKeyList(secrets)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(current.Keys, func(e keys.Entry) bool { return e.Label == label }) {
		return fmt.Errorf("the key list already has a key labelled %q", label)
	}
	signer, err := openSigningRoot(secrets, current, options)
	if err != nil {
		return err
	}
	root, err := createRoot(secrets, label, newRootKey)
	if err != nil {
		return err
	}
	next := nextVersion(current)
	next.Keys = append(next.Keys, keys.Entry{Key: root.Public(), Label: label, Scopes: []string{keys.ScopeRoot}})
	err = signNext(secrets, current, next, signer)
	if err != nil {
		// The new root is in no list, so it is of no use.
		os.RemoveAll(filepath.Dir(rootKeyPath(secrets, label)))
		return err
	}
	fmt.Fprintf(out, "Made root %q, %s\n", label, root.Public().Fingerprint())
	fmt.Fprintf(out, "Signed version %d of the key list with %q\n", next.Version, signer.label)
	return nil
}

// addKey signs the next version of the list with key added.
func addKey(secrets, text string, options keyOptions, out io.Writer) error {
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
		if !entry.Expires.After(keyClock()) {
			return errors.New("--expires is not in the future")
		}
	}
	current, err := readOwnKeyList(secrets)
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
	next := nextVersion(current)
	next.Keys = append(next.Keys, entry)
	err = next.Validate()
	if err != nil {
		return err
	}
	signer, err := openSigningRoot(secrets, current, options)
	if err != nil {
		return err
	}
	err = signNext(secrets, current, next, signer)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Added %s to version %d of the key list\n", key.Fingerprint(), next.Version)
	return nil
}

// removeKey signs the next version of the list without the key that match
// names, by its label, fingerprint or text. With root it removes only a
// root, which ghost root remove does, and without it only a key that is not
// one.
func removeKey(secrets, match string, root bool, options keyOptions, out io.Writer) error {
	current, err := readOwnKeyList(secrets)
	if err != nil {
		return err
	}
	next := nextVersion(current)
	var removed, other []keys.Entry
	next.Keys = slices.DeleteFunc(next.Keys, func(e keys.Entry) bool {
		if e.Label != match && e.Key.Fingerprint() != match && e.Key.String() != match {
			return false
		}
		if slices.Contains(e.Scopes, keys.ScopeRoot) != root {
			other = append(other, e)
			return false
		}
		removed = append(removed, e)
		return true
	})
	if len(removed) == 0 && len(other) != 0 && !root {
		return fmt.Errorf("%q is a root: remove it with ghost root remove", match)
	}
	if len(removed) == 0 && len(other) != 0 && root {
		return fmt.Errorf("%q is not a root: remove it with ghost keys remove", match)
	}
	if len(removed) != 1 {
		return fmt.Errorf("%d keys in the list match %q", len(removed), match)
	}
	err = next.Validate()
	if err != nil {
		return err
	}
	signer, err := openSigningRoot(secrets, current, options)
	if err != nil {
		return err
	}
	err = signNext(secrets, current, next, signer)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Removed %s from version %d of the key list\n", removed[0].Key.Fingerprint(), next.Version)
	if root {
		fmt.Fprintf(out, "Nodes stop trusting it once they take this version. Its sealed key is kept: delete it once every node has.\n")
	}
	return nil
}

// showKeys prints the key list.
func showKeys(secrets string, asJSON bool, out io.Writer) error {
	list, err := readOwnKeyList(secrets)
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

func nextVersion(current *keys.List) keys.List {
	next := *current
	next.Version++
	next.Keys = slices.Clone(current.Keys)
	return next
}

// signNext signs next with signer and writes it in place of current, once
// current would accept it, as a node holding current would.
func signNext(secrets string, current *keys.List, next keys.List, signer labelledRoot) error {
	envelope, err := keys.SignList(next, signer.key)
	if err != nil {
		return err
	}
	_, err = current.Accept(envelope, keyClock())
	if err != nil {
		return err
	}
	return writeKeyList(secrets, envelope, true)
}

// A labelledRoot is an opened root key and its label.
type labelledRoot struct {
	label string
	key   *keys.HybridKey
}

// openSigningRoot opens the root that signs the next version of current:
// the file options.rootFile, the root labelled options.root, or the only
// root in the list that is on this machine.
func openSigningRoot(secrets string, current *keys.List, options keyOptions) (labelledRoot, error) {
	if options.rootFile != "" {
		if options.root != "" {
			return labelledRoot{}, errors.New("name the root with --root or --root-file, not both")
		}
		return openRootFile(current, options.rootFile)
	}
	label := options.root
	if label == "" {
		var here []string
		for _, entry := range current.Keys {
			if slices.Contains(entry.Scopes, keys.ScopeRoot) && exists(rootKeyPath(secrets, entry.Label)) {
				here = append(here, entry.Label)
			}
		}
		if len(here) != 1 {
			return labelledRoot{}, fmt.Errorf("%d roots of the key list are on this machine: name one with --root or --root-file", len(here))
		}
		label = here[0]
	}
	if !validLabel.MatchString(label) {
		return labelledRoot{}, fmt.Errorf("invalid root label %q", label)
	}
	path := rootKeyPath(secrets, label)
	public, err := readPublicKeyFile(path + ".pub")
	if err != nil {
		return labelledRoot{}, err
	}
	// Check the root may sign before asking for its passphrase.
	err = current.Allows(public, keys.ScopeRoot, "", keyClock())
	if err != nil {
		return labelledRoot{}, fmt.Errorf("root %q cannot sign the key list: %w", label, err)
	}
	data, err := readPrivateKeyFile(path, secrets, filepath.Join(secrets, "roots"))
	if err != nil {
		return labelledRoot{}, err
	}
	key, err := openRoot(path, data)
	if err != nil {
		return labelledRoot{}, err
	}
	if !key.Public().Equal(public) {
		return labelledRoot{}, fmt.Errorf("%s does not match its public key", path)
	}
	return labelledRoot{label, key}, nil
}

// maxRootFileSize is more than a sealed root needs.
const maxRootFileSize = 1024

// openRootFile opens a root kept outside the secrets folder. A USB stick's
// file system may not keep modes, so the file is not held to 0600: the
// passphrase protects it, and a root must have one. If its public key is
// beside it, ghost checks the root may sign before asking for the passphrase.
func openRootFile(current *keys.List, path string) (labelledRoot, error) {
	err := config.CheckIgnored(path)
	if err != nil {
		return labelledRoot{}, err
	}
	public, err := readPublicKeyFile(path + ".pub")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return labelledRoot{}, err
	}
	if err == nil {
		err = current.Allows(public, keys.ScopeRoot, "", keyClock())
		if err != nil {
			return labelledRoot{}, fmt.Errorf("%s cannot sign the key list: %w", path, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return labelledRoot{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRootFileSize {
		return labelledRoot{}, fmt.Errorf("%s is not a sealed root key", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return labelledRoot{}, err
	}
	key, err := openRoot(path, data)
	if err != nil {
		return labelledRoot{}, err
	}
	if !public.IsZero() && !key.Public().Equal(public) {
		return labelledRoot{}, fmt.Errorf("%s does not match its public key", path)
	}
	err = current.Allows(key.Public(), keys.ScopeRoot, "", keyClock())
	if err != nil {
		return labelledRoot{}, fmt.Errorf("%s cannot sign the key list: %w", path, err)
	}
	entry, _ := current.Find(key.Public())
	return labelledRoot{entry.Label, key}, nil
}

// openRoot asks for the passphrase of the sealed root in data, from path.
func openRoot(path string, data []byte) (*keys.HybridKey, error) {
	if !passphrase.IsSealed(data) {
		return nil, fmt.Errorf("%s has no passphrase, and a root must have one", path)
	}
	seed, err := rootKey.Open(data)
	if err != nil {
		return nil, err
	}
	return keys.NewHybridKey(seed)
}

// createRoot makes a hybrid root key, sealed with a new passphrase, and
// writes it and its public key in a folder of its own.
func createRoot(secrets, label string, sealed passphrase.Key) (*keys.HybridKey, error) {
	if !validLabel.MatchString(label) {
		return nil, fmt.Errorf("invalid root label %q: use up to 32 lowercase letters, digits and dashes", label)
	}
	path := rootKeyPath(secrets, label)
	err := config.CheckIgnored(path)
	if err != nil {
		return nil, err
	}
	if exists(filepath.Dir(path)) {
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

// readOwnKeyList reads the key list ghost last signed. It trusts the roots
// named in the list itself, so it only shows that the file is whole and was
// signed by one of them: ghost checks the root it signs with against it, and
// a node checks every list against the one before.
func readOwnKeyList(secrets string) (*keys.List, error) {
	_, list, err := readKeyListFile(secrets)
	return list, err
}

// writeKeyList writes envelope as the key list, replacing the one there only
// if replace is set.
func writeKeyList(secrets string, envelope keys.Envelope, replace bool) error {
	path := keyListPath(secrets)
	err := os.MkdirAll(filepath.Dir(path), 0700)
	if err != nil {
		return err
	}
	data, err := envelope.Readable()
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if !replace {
		return signing.WriteNewFile(path, data, 0644)
	}
	temporary := path + ".new"
	os.Remove(temporary)
	err = signing.WriteNewFile(temporary, data, 0644)
	if err != nil {
		return err
	}
	err = os.Rename(temporary, path)
	if err != nil {
		os.Remove(temporary)
		return err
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
	if !exists(text) {
		return keys.PublicKey{}, fmt.Errorf("%q is neither a key written as algorithm:hex nor a file holding one", text)
	}
	return readPublicKeyFile(text)
}

func readPublicKeyFile(path string) (keys.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return keys.PublicKey{}, err
	}
	text := strings.TrimSpace(string(data))
	if !strings.Contains(text, ":") {
		// ghost wrote Ed25519 keys as bare hex before keys named their
		// algorithm, as the deploy key made then still is.
		old, err := hex.DecodeString(text)
		if err != nil || len(old) != ed25519.PublicKeySize {
			return keys.PublicKey{}, fmt.Errorf("%s: not an Ed25519 public key", path)
		}
		return keys.Ed25519Key(old), nil
	}
	key, err := keys.ParsePublicKey(text)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%s: %w", path, err)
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

// keyCommand runs ghost root or ghost keys. They work in an app folder, with
// its secrets, or anywhere else with the operator's.
func keyCommand(command, subcommand string, args []string, options keyOptions) error {
	secrets, err := keySecrets()
	if err != nil {
		return exit.Failed(err)
	}
	argument := ""
	if len(args) > 1 {
		return exit.Usage(fmt.Errorf("unexpected argument %q", args[1]))
	}
	if len(args) == 1 {
		argument = args[0]
	}
	out := io.Writer(os.Stdout)
	switch command + " " + subcommand {
	case "root new":
		if argument == "" {
			argument = "root"
		}
		err = makeRoot(secrets, argument, out)
	case "root add":
		if argument == "" {
			return exit.Usage(errors.New("ghost root add needs a label for the new root"))
		}
		err = addRoot(secrets, argument, options, out)
	case "root remove":
		if argument == "" {
			return exit.Usage(errors.New("ghost root remove needs the root's label or fingerprint"))
		}
		err = removeKey(secrets, argument, true, options, out)
	case "keys ":
		if argument != "" {
			return exit.Usage(fmt.Errorf("unexpected argument %q", argument))
		}
		err = showKeys(secrets, options.asJSON, out)
	case "keys add":
		if argument == "" {
			return exit.Usage(errors.New("ghost keys add needs a key, or a file holding one"))
		}
		err = addKey(secrets, argument, options, out)
	case "keys remove":
		if argument == "" {
			return exit.Usage(errors.New("ghost keys remove needs a key's label or fingerprint"))
		}
		err = removeKey(secrets, argument, false, options, out)
	default:
		return exit.Usage(fmt.Errorf("unknown command ghost %s %s", command, subcommand))
	}
	if err != nil {
		return exit.Failed(err)
	}
	return nil
}

// keySecrets returns the app's secrets folder, if ghost runs in an app, and
// the operator's otherwise.
func keySecrets() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	_, app, err := config.Find(dir)
	if err == nil {
		return app.Secrets, nil
	}
	return operator.Dir()
}
