package deploy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Trust is what a host checks a stored release against before starting it.
// A release is checked when it is uploaded, and again at every start, so a
// file that changed on the disk since then does not run.
type Trust struct {
	// App is the name of the service the host runs.
	App string
	// Kind is KindService for a background service, and empty for the app.
	Kind string
	// Keys are the deploy public keys the image carries, used when there is
	// no Keyring.
	Keys []ed25519.PublicKey
	// Keyring is what the node trusts: the image's keys until it is given a
	// root, and its key lists then.
	Keyring *keys.Keyring
}

// startKeys returns the keys whose signature lets a stored release start.
func (t Trust) startKeys() []ed25519.PublicKey {
	if t.Keyring == nil {
		return t.Keys
	}
	return t.Keyring.StartKeys(t.App)
}

// Verify checks the release id in the store at root. A release must have a
// manifest signed by one of the host's keys, for this app, which matches the
// executable.
func (t Trust) Verify(root, id string) error {
	if !releaseID.MatchString(id) {
		return errors.New("invalid release ID")
	}
	dir := filepath.Join(root, "releases", id)
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("release manifest: %w", err)
	}
	signature, err := os.ReadFile(filepath.Join(dir, "manifest.sig"))
	if err != nil {
		return fmt.Errorf("release signature: %w", err)
	}
	if !signedBy(t.startKeys(), manifest, signature) {
		return errors.New("release signature could not be verified")
	}
	var signed struct {
		Schema int    `json:"schema"`
		App    string `json:"app"`
		Kind   string `json:"kind"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	err = json.Unmarshal(manifest, &signed)
	if err != nil || signed.Schema != 1 || signed.App != t.App || signed.Kind != t.Kind || signed.SHA256 != id || signed.Size <= 0 {
		return errors.New("manifest does not match the app, its kind or the release ID")
	}
	limit := int64(maxUpload)
	if t.Kind == KindService {
		limit = maxServiceUpload
	}
	return verifyExecutable(dir, signed.SHA256, signed.Size, limit)
}

// verifyExecutable checks the size and hash of a release's executable.
func verifyExecutable(dir, want string, size, limit int64) error {
	f, err := os.Open(filepath.Join(dir, "app"))
	if err != nil {
		return fmt.Errorf("release executable: %w", err)
	}
	defer f.Close()
	hash := sha256.New()
	// One byte over the limit shows a file that is too large without reading
	// all of it.
	read, err := io.Copy(hash, io.LimitReader(f, limit+1))
	if err != nil {
		return fmt.Errorf("release executable: %w", err)
	}
	if read != size || hex.EncodeToString(hash.Sum(nil)) != want {
		return errors.New("release executable does not match its signed hash")
	}
	return nil
}

// signedBy reports whether one of keys made signature over data.
func signedBy(candidates []ed25519.PublicKey, data, signature []byte) bool {
	for _, key := range candidates {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, data, signature) {
			return true
		}
	}
	return false
}
