package release

import (
	"encoding/json"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// MaintainersList names the project release signers' key list.
const MaintainersList = "maintainers"

// ProjectScopes limits project authority to release signing.
var ProjectScopes = []string{keys.ScopeRelease}

// SignMaintainers validates and signs maintainers.json with a project root.
func SignMaintainers(list keys.List, root keys.Signer) ([]byte, error) {
	if list.Name != MaintainersList {
		return nil, fmt.Errorf("the maintainer list must be named %q", MaintainersList)
	}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		return nil, err
	}
	return envelope.Readable()
}

// InstallMaintainers verifies the project root signature for release-only trust.
func InstallMaintainers(keyring *keys.Keyring, root keys.PublicKey, data []byte) (*keys.List, error) {
	envelope, err := maintainersEnvelope(data)
	if err != nil {
		return nil, err
	}
	return keyring.Install(ProjectScopes, []keys.PublicKey{root}, envelope)
}

// UpdateMaintainers accepts newer lists signed by a current root. Equal versions
// do nothing. Nodes without a project root never adopt the list.
func UpdateMaintainers(keyring *keys.Keyring, data []byte) (*keys.List, bool, error) {
	envelope, err := maintainersEnvelope(data)
	if err != nil {
		return nil, false, err
	}
	return keyring.Update(envelope)
}

// Verify the list name to prevent substitution across lists.
func maintainersEnvelope(data []byte) (keys.Envelope, error) {
	var envelope keys.Envelope
	err := json.Unmarshal(data, &envelope)
	if err != nil {
		return keys.Envelope{}, fmt.Errorf("invalid maintainer list: %w", err)
	}
	var list keys.List
	err = json.Unmarshal(envelope.Payload, &list)
	if err != nil {
		return keys.Envelope{}, fmt.Errorf("invalid maintainer list: %w", err)
	}
	if list.Name != MaintainersList {
		return keys.Envelope{}, fmt.Errorf("the maintainer list is named %q, not %q", list.Name, MaintainersList)
	}
	return envelope, nil
}
