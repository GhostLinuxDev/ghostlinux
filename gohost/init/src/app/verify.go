package app

import (
	"bytes"
	"errors"

	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// The manager has a public copy. PID 1 only accepts chains starting at
// the image, the console claim, or an already trusted enrolment key.
type authority struct {
	ring        *keys.Keyring
	nonce       string
	fingerprint string
	key         []byte
	attempts    int
	bootPolicy
}

type bootPolicy struct {
	Version   release.Version `json:",omitzero"`
	Pending   release.Version `json:",omitzero"`
	Channels  map[string]release.Channel
	Revisions map[string]uint64 `json:",omitempty"`
}

func (a *authority) authorize(q ipc.Request) (*release.Manifest, error) {
	if len(q.Manifest) > 256<<10 {
		return nil, errors.New("oversize manifest")
	}
	if q.Name != "" {
		ch, ok := a.Channels[q.Name]
		if !ok {
			return nil, errors.New("unknown release channel")
		}
		m, err := ch.OpenManifest(q.Manifest, a.ring)
		if err != nil {
			return nil, err
		}
		if m.Build != "" {
			return nil, errors.New("local build on release channel")
		}
		return m, nil
	}
	for _, k := range a.ring.Keys(keys.ScopeRelease, "") {
		s, err := q.Signed.VerifySystem(k)
		if err == nil && s.Component == intent.ComponentRelease && a.nonce != "" && s.Nonce == a.nonce && s.Size == int64(len(q.Manifest)) && s.SHA256 == release.HashFile(q.Manifest) {
			a.nonce = ""
			return release.OpenManifest(q.Manifest, a.ring)
		}
	}
	return nil, errors.New("unauthorized system upgrade")
}

// checkPair verifies exactly the bytes that will be written by init.
func (a *authority) checkPair(q ipc.Request, k, i []byte) (release.Version, error) {
	var zero release.Version
	m, err := a.authorize(q)
	if err != nil {
		return zero, err
	}
	if m.Build == "" && m.Version.Compare(a.Version) <= 0 {
		return zero, errors.New("system downgrade refused")
	}
	if err = m.Check("bzImage", bytes.NewReader(k)); err != nil {
		return zero, err
	}
	if err = m.Check("initramfs-node.cpio.gz", bytes.NewReader(i)); err != nil {
		return zero, err
	}
	return m.Version, nil
}
