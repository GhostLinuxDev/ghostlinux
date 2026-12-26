package release

import (
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// The project's channels.
const (
	Stable  = "stable"
	Testing = "testing"
)

// Channel revisions must increase to prevent replay, even when rolling back to an
// older release.
type Channel struct {
	Channel  string  `json:"channel"`
	Revision uint64  `json:"revision"`
	Version  Version `json:"version"`
	// Manifest is the SHA-256 of the release's manifest.json, as hex.
	Manifest string `json:"manifest"`
	// Signer is the key that signed the channel file, when it was opened.
	Signer keys.PublicKey `json:"-"`
}

// Validate checks lowercase channel name, revision, version and manifest hash.
func (c *Channel) Validate() error {
	if !validChannelName(c.Channel) {
		return fmt.Errorf("invalid channel name %q", c.Channel)
	}
	if c.Revision == 0 {
		return fmt.Errorf("the %s channel file has no revision", c.Channel)
	}
	if c.Version.IsZero() {
		return fmt.Errorf("the %s channel file has no version", c.Channel)
	}
	if !isSHA256(c.Manifest) {
		return fmt.Errorf("the %s channel file's manifest SHA-256 is invalid", c.Channel)
	}
	return nil
}

func validChannelName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, c := range name {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// Follows requires the expected channel and a strictly newer revision.
func (c *Channel) Follows(channel string, last uint64) error {
	if c.Channel != channel {
		return fmt.Errorf("the channel file is for %s, not %s", c.Channel, channel)
	}
	if c.Revision <= last {
		return fmt.Errorf("revision %d of the %s channel is not newer than revision %d", c.Revision, c.Channel, last)
	}
	return nil
}

// OpenManifest checks manifest hash, version and signing authority.
func (c *Channel) OpenManifest(data []byte, keyring *keys.Keyring) (*Manifest, error) {
	if HashFile(data) != c.Manifest {
		return nil, fmt.Errorf("the manifest does not match the SHA-256 in revision %d of the %s channel", c.Revision, c.Channel)
	}
	manifest, err := OpenManifest(data, keyring)
	if err != nil {
		return nil, err
	}
	if manifest.Version != c.Version {
		return nil, fmt.Errorf("the %s channel names release %s, but its manifest is of %s", c.Channel, c.Version, manifest.Version)
	}
	return manifest, nil
}

// SignChannel validates and signs the file. Readers check signer authorization.
func SignChannel(channel Channel, signer keys.Signer) ([]byte, error) {
	err := channel.Validate()
	if err != nil {
		return nil, err
	}
	return seal(keys.ChannelPrefix, channel, signer)
}

// OpenChannel verifies the signer. Use Follows to check freshness.
func OpenChannel(data []byte, keyring *keys.Keyring) (*Channel, error) {
	var channel Channel
	signer, err := open(data, keys.ChannelPrefix, keyring, &channel)
	if err != nil {
		return nil, fmt.Errorf("channel file: %w", err)
	}
	err = channel.Validate()
	if err != nil {
		return nil, err
	}
	channel.Signer = signer
	return &channel, nil
}
