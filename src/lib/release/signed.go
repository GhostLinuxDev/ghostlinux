package release

import (
	"encoding/json"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// seal marshals value and signs it as the type that prefix names, and
// returns the file to publish: the envelope as JSON, with what was signed
// readable in it.
func seal(prefix string, value any, signer keys.Signer) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	envelope, err := keys.Seal(prefix, payload, signer)
	if err != nil {
		return nil, err
	}
	return envelope.Readable()
}

// open reads a published file of the type that prefix names into value, if
// keyring lets its signer sign releases: through a list the node took, up to
// a root it was given with the release scope. It returns the signer.
//
// Unknown fields are ignored, unlike in key lists: a node must be able to
// read the manifest of a release newer than itself, to upgrade to it.
func open(data []byte, prefix string, keyring *keys.Keyring, value any) (keys.PublicKey, error) {
	var envelope keys.Envelope
	err := json.Unmarshal(data, &envelope)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("invalid signed file: %w", err)
	}
	trusted := func(key keys.PublicKey) error {
		return keyring.Allows(key, keys.ScopeRelease, "")
	}
	payload, err := envelope.Open(prefix, trusted)
	if err != nil {
		return keys.PublicKey{}, err
	}
	err = json.Unmarshal(payload, value)
	if err != nil {
		return keys.PublicKey{}, err
	}
	return envelope.Key, nil
}
