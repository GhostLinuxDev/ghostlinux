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

// Next copies the current keys into a new list version.
func Next(current *keys.List) keys.List {
	next := *current
	next.Version++
	next.Keys = slices.Clone(current.Keys)
	return next
}

// SignNext replaces current only if nodes on current would accept next.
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

// Write saves the envelope, overwriting only when replace is set.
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
	os.Remove(path + ".new")
	return signing.ReplaceFile(path, data, 0644)
}

// ReadPublicKey reads an algorithm:hex file.
func ReadPublicKey(path string) (keys.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return keys.PublicKey{}, err
	}
	text := strings.TrimSpace(string(data))
	if !strings.Contains(text, ":") {
		// Legacy deploy keys contain bare Ed25519 hex.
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

// Remove matches by label, fingerprint or text and returns the removed key. The
// root flag selects roots exclusively. The remaining list must be valid.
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
