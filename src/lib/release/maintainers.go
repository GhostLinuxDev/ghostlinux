package release

import (
	"encoding/json"
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// MaintainersList is the name of the project's key list, maintainers.json:
// the maintainers who sign releases, under the project root.
const MaintainersList = "maintainers"

// ProjectScopes are what the project root covers on a node enrolled with it:
// releases only, so nothing the project signs can deploy, enrol or change
// settings.
var ProjectScopes = []string{keys.ScopeRelease}

// SignMaintainers validates list, the next version of the maintainer list,
// and signs it with a project root, and returns maintainers.json.
func SignMaintainers(list keys.List, root keys.Signer) ([]byte, error) {
	if list.Name != MaintainersList {
		return nil, fmt.Errorf("the maintainer list must be named %q", MaintainersList)
	}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(envelope, "", "  ")
}

// InstallMaintainers gives keyring the maintainer list in data, signed by
// root, the project root, which the node then trusts for releases only. It is
// for enrolling a node with automatic updates.
func InstallMaintainers(keyring *keys.Keyring, root keys.PublicKey, data []byte) (*keys.List, error) {
	envelope, err := maintainersEnvelope(data)
	if err != nil {
		return nil, err
	}
	return keyring.Install(ProjectScopes, []keys.PublicKey{root}, envelope)
}

// UpdateMaintainers takes the maintainer list in data, maintainers.json as
// fetched, in place of the version keyring holds, if a root in that version
// signed it and its version is higher. The same version again is no change.
// A node enrolled without the project root holds no maintainer list, and
// takes none.
func UpdateMaintainers(keyring *keys.Keyring, data []byte) (*keys.List, bool, error) {
	envelope, err := maintainersEnvelope(data)
	if err != nil {
		return nil, false, err
	}
	return keyring.Update(envelope)
}

// maintainersEnvelope reads maintainers.json, and checks it names itself the
// maintainer list, so that it cannot stand in for another list the node
// holds.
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
