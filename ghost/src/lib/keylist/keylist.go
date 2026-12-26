// Package keylist manages the operator's signed list of authorized keys.
package keylist

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Name identifies the list supplied with the roots at enrolment.
const Name = "operator"

// Clock is the time keys expire against. Tests replace it.
var Clock = time.Now

// Path locates the latest signed key list.
func Path(secrets string) string {
	return filepath.Join(secrets, "keys", Name+".json")
}

// Read reads the key list ghost last signed, and its envelope.
func Read(secrets string) (keys.Envelope, *keys.List, error) {
	data, err := os.ReadFile(Path(secrets))
	if errors.Is(err, os.ErrNotExist) {
		return keys.Envelope{}, nil, fmt.Errorf("no key list at %s. Check the configured secrets directory or restore the signed list. Use ghost root new only for a new operator", Path(secrets))
	}
	if err != nil {
		return keys.Envelope{}, nil, err
	}
	var envelope keys.Envelope
	err = json.Unmarshal(data, &envelope)
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", Path(secrets), err)
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", Path(secrets), err)
	}
	// A root's expiry does not stop ghost reading the list it signed.
	list, err := keys.AcceptFirst(envelope, roots, time.Time{})
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", Path(secrets), err)
	}
	if list.Name != Name {
		return keys.Envelope{}, nil, fmt.Errorf("%s is the %s key list", Path(secrets), list.Name)
	}
	return envelope, list, nil
}

// EnrollingRoots checks the deploy key can enrol before returning roots to avoid
// locking out the operator.
func EnrollingRoots(secrets string, list *keys.List) ([]keys.PublicKey, error) {
	deploy, err := signing.Load(secrets)
	if err != nil {
		return nil, err
	}
	err = list.Allows(keys.Ed25519Signer(deploy).Public(), keys.ScopeEnrol, "", Clock())
	if err != nil {
		return nil, fmt.Errorf("the key list does not let this machine's deploy key enrol, so the node would shut it out: %w", err)
	}
	var roots []keys.PublicKey
	for _, entry := range list.Keys {
		if slices.Contains(entry.Scopes, keys.ScopeRoot) {
			roots = append(roots, entry.Key)
		}
	}
	return roots, nil
}

// Keyring loads the operator's list as an enrolled node would.
func Keyring(secrets string) (*keys.Keyring, error) {
	envelope, _, err := Read(secrets)
	if err != nil {
		return nil, err
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		return nil, err
	}
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		return nil, err
	}
	_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
	if err != nil {
		return nil, err
	}
	return keyring, nil
}

// CheckReleaseKey checks release scope before upload. Without a list, nodes grant
// the image's deploy key every scope.
func CheckReleaseKey(secrets string) error {
	_, err := os.Stat(Path(secrets))
	if err != nil {
		return nil
	}
	_, list, err := Read(secrets)
	if err != nil {
		return err
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		return err
	}
	err = list.Allows(keys.Ed25519Signer(deploy).Public(), keys.ScopeRelease, "", Clock())
	if err != nil {
		return fmt.Errorf("the key list does not let this machine's deploy key sign releases, so no node would take the upgrade: %w", err)
	}
	return nil
}
