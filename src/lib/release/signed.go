package release

import (
	"encoding/json"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Sign with the type prefix and publish a readable JSON envelope.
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

// Verify release scope and return the signer. Ignore unknown fields so older nodes
// can read newer release manifests.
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
