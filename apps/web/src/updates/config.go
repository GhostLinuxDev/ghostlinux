package updates

import (
	"encoding/json"
	"fmt"

	trusted "github.com/ghostlinuxdev/ghostlinux/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// LoadKeyring returns the keys the feed trusts to sign releases: those in
// the project's key list, which is built into the app, once the root whose
// fingerprint is pinned beside it has been found to have signed it.
func LoadKeyring() (*keys.Keyring, error) {
	return releaseKeyring(trusted.Operator, trusted.OperatorRoot)
}

// releaseKeyring returns a keyring holding the list in data, which the root
// with fingerprint root must have signed, and trusts its keys only to sign
// releases.
func releaseKeyring(data []byte, root string) (*keys.Keyring, error) {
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
