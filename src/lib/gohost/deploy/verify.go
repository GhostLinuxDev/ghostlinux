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

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Trust is what a host checks a stored release against before starting it.
// A release is checked when it is uploaded, and again at every start, so a
// file that changed on the disk since then does not run.
type Trust struct {
	// App is the name of the service the host runs.
	App string
	// Kind is KindService for a background service, KindHelper for a helper,
	// and empty for the app.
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
	_, err := t.Release(root, id)
	return err
}

// Release is what a release's signed manifest asks of the node.
type Release struct {
	// Helpers are the helpers the release may run, which only an app's may.
	Helpers []string
	// Limits are the limits on a request it asked for, which only an app's
	// may.
	Limits contact.Limits
}

// Release checks the release id in the store at root as Verify does, and
// returns what its signed manifest asks of the node.
func (t Trust) Release(root, id string) (Release, error) {
	if !apprelease.ValidName(id) {
		return Release{}, errors.New("invalid release ID")
	}
	dir := filepath.Join(root, "releases", id)
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Release{}, fmt.Errorf("release manifest: %w", err)
	}
	signature, err := os.ReadFile(filepath.Join(dir, "manifest.sig"))
	if err != nil {
		return Release{}, fmt.Errorf("release signature: %w", err)
	}
	if !signedBy(t.startKeys(), manifest, signature) {
		return Release{}, errors.New("release signature could not be verified")
	}
	var signed apprelease.Manifest
	err = json.Unmarshal(manifest, &signed)
	if err != nil || signed.Schema != 1 || signed.App != t.App || signed.Kind != t.Kind || signed.Size <= 0 || !namesRelease(id, signed) {
		return Release{}, errors.New("manifest does not match the app, its kind or the release ID")
	}
	options, err := releaseOptions(signed)
	if err != nil {
		return Release{}, err
	}
	limit, err := ReleaseLimit(signed.MaxReleaseMB)
	if err != nil {
		return Release{}, err
	}
	err = verifyExecutable(dir, signed.SHA256, signed.Size, limit)
	if err != nil {
		return Release{}, err
	}
	return options, nil
}

// namesRelease reports whether id names the release of the signed manifest:
// the ID apprelease gives it, or the SHA-256 of its executable, the ID a
// release had before, which a node keeps releases from then by.
func namesRelease(id string, manifest apprelease.Manifest) bool {
	return id == apprelease.ID(manifest) || id == manifest.SHA256
}

// Keep the deploy API in sync with the rules ghost applies before upload.
const (
	MaxHelpers        = apprelease.MaxHelpers
	MaxRequestBytes   = apprelease.MaxRequestBytes
	MaxRequestTimeout = apprelease.MaxRequestTimeout
	MaxReleaseMB      = apprelease.MaxReleaseMB
)

func AppLimits(kind string, maxBytes int64, timeout string) (contact.Limits, error) {
	return apprelease.AppLimits(kind, maxBytes, timeout)
}

func ReleaseLimit(mb int64) (int64, error)  { return apprelease.ReleaseLimit(mb) }
func CheckVolume(kind, volume string) error { return apprelease.CheckVolume(kind, volume) }

// releaseOptions checks the same manifest settings on upload and every start.
func releaseOptions(m apprelease.Manifest) (Release, error) {
	if err := apprelease.CheckHelpers(m.Kind, m.Helpers); err != nil {
		return Release{}, err
	}
	limits, err := AppLimits(m.Kind, m.MaxRequestBytes, m.RequestTimeout)
	return Release{Helpers: m.Helpers, Limits: limits}, err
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

// verifyStatement tries only the keys permitted for the requested scope.
func verifyStatement[T any](candidates []ed25519.PublicKey, verify func(ed25519.PublicKey) (T, error)) (T, error) {
	var statement T
	err := errors.New("this host has no deploy public key")
	for _, key := range candidates {
		statement, err = verify(key)
		if err == nil {
			return statement, nil
		}
	}
	var zero T
	return zero, err
}
