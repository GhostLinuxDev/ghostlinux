package updates

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// LoadKeyring returns the keys the feed trusts to sign releases, from the
// app's config: RELEASE_KEY_LIST, a signed key list, base64 encoded as
// "base64 < keys/operator.json" prints it, and RELEASE_ROOTS, the public keys
// of its roots, separated by spaces. The list is taken only if one of those
// roots signed it, so the roots are pinned in the config, not read from the
// list.
func LoadKeyring() (*keys.Keyring, error) {
	data, err := config.GetPEM("RELEASE_KEY_LIST")
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("the config has no RELEASE_KEY_LIST")
	}
	var roots []keys.PublicKey
	for _, text := range strings.Fields(config.Get("RELEASE_ROOTS")) {
		root, err := keys.ParsePublicKey(text)
		if err != nil {
			return nil, fmt.Errorf("RELEASE_ROOTS: %w", err)
		}
		roots = append(roots, root)
	}
	if len(roots) == 0 {
		return nil, errors.New("the config has no RELEASE_ROOTS")
	}
	return releaseKeyring(data, roots)
}

// releaseKeyring returns a keyring holding the list in data, signed by one of
// roots, whose keys it trusts only to sign releases.
func releaseKeyring(data []byte, roots []keys.PublicKey) (*keys.Keyring, error) {
	var envelope keys.Envelope
	err := json.Unmarshal(data, &envelope)
	if err != nil {
		return nil, fmt.Errorf("RELEASE_KEY_LIST: %w", err)
	}
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		return nil, err
	}
	_, err = keyring.Install([]string{keys.ScopeRelease}, roots, envelope)
	if err != nil {
		return nil, fmt.Errorf("RELEASE_KEY_LIST: %w", err)
	}
	return keyring, nil
}
