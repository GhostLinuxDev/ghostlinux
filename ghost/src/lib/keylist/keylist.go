// Package keylist keeps the operator's key list in the secrets folder: the
// latest version ghost signed, which names the keys that may deploy, enrol
// and sign, under the operator's roots.
package keylist

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Name names the operator's key list. A node is given it, and its roots,
// when it is enrolled.
const Name = "operator"

// Clock is the time keys expire against. Tests replace it.
var Clock = time.Now

// Path returns the file of the signed key list, the latest version ghost
// signed.
func Path(secrets string) string {
	return filepath.Join(secrets, "keys", Name+".json")
}

// Read reads the key list ghost last signed, and its envelope.
func Read(secrets string) (keys.Envelope, *keys.List, error) {
	data, err := os.ReadFile(Path(secrets))
	if errors.Is(err, os.ErrNotExist) {
		return keys.Envelope{}, nil, fmt.Errorf("there is no key list: make a root with ghost root new")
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
