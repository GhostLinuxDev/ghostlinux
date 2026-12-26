package updates

import (
	"encoding/json"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// LoadKeyring verifies the list against the pinned root and trusts its keys only
// for releases.
func LoadKeyring(data []byte, root string) (*keys.Keyring, error) {
	var envelope keys.Envelope
	err := json.Unmarshal(data, &envelope)
	if err != nil {
		return nil, fmt.Errorf("the key list: %w", err)
	}
	if envelope.Key.Fingerprint() != root {
		return nil, fmt.Errorf("the key list is signed by %s, not the pinned root %s", envelope.Key.Fingerprint(), root)
	}
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		return nil, err
	}
	_, err = keyring.Install([]string{keys.ScopeRelease}, []keys.PublicKey{envelope.Key}, envelope)
	if err != nil {
		return nil, fmt.Errorf("the key list: %w", err)
	}
	return keyring, nil
}
