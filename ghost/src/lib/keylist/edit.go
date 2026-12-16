package keylist

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Next is the version of the list after current, with the same keys, for a
// change to be made to.
func Next(current *keys.List) keys.List {
	next := *current
	next.Version++
	next.Keys = slices.Clone(current.Keys)
	return next
}

// SignNext signs next with root and writes it in place of current, once
// current would accept it, as a node holding current would.
func SignNext(secrets string, current *keys.List, next keys.List, root *keys.HybridKey) error {
	envelope, err := keys.SignList(next, root)
	if err != nil {
		return err
	}
	_, err = current.Accept(envelope, Clock())
	if err != nil {
		return err
	}
	return Write(secrets, envelope, true)
}

// Write writes envelope as the key list, replacing the one there only
// if replace is set.
func Write(secrets string, envelope keys.Envelope, replace bool) error {
	path := Path(secrets)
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

// ReadPublicKey reads the public key in the file at path, written as
// algorithm:hex.
func ReadPublicKey(path string) (keys.PublicKey, error) {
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

// Remove takes out of next the key that match names, by its label,
// fingerprint or text, and returns it. With root it removes only a root, and
// without it only a key that is not one. The list must still be valid
// without it.
func Remove(next *keys.List, match string, root bool) (keys.Entry, error) {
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
		return keys.Entry{}, fmt.Errorf("%q is a root: remove it with ghost root remove", match)
	}
	if len(removed) == 0 && len(other) != 0 && root {
		return keys.Entry{}, fmt.Errorf("%q is not a root: remove it with ghost keys remove", match)
	}
	if len(removed) != 1 {
		return keys.Entry{}, fmt.Errorf("%d keys in the list match %q", len(removed), match)
	}
	err := next.Validate()
	if err != nil {
		return keys.Entry{}, err
	}
	return removed[0], nil
}
