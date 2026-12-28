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
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

// Trust verifies releases on upload and every start to detect on-disk changes.
type Trust struct {
	// App is the name of the service the host runs.
	App string
	// Kind is empty for the app, KindService or KindHelper otherwise.
	Kind    string
	Keyring *keys.Keyring
}

// Verify checks the authorized signature, app identity and executable against the
// stored manifest.
func (t Trust) Verify(root, id string) error {
	if _, err := t.Release(root, id); err != nil {
		return fmt.Errorf("verify release %s: %w", id, err)
	}
	return nil
}

// Release is what a release's signed manifest asks of the node.
type Release struct {
	// Helpers are the helpers the release may run, which only an app's may.
	Helpers []string
	// Only apps may request proxy limits.
	Limits route.Limits
}

// Release verifies the stored release and returns its node requirements.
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
	if t.Keyring == nil || !signedBy(t.Keyring.StartKeys(t.App), manifest, signature) {
		return Release{}, errors.New("release signature could not be verified")
	}
	signed, options, err := checkManifest(manifest, t.App, t.Kind, id)
	if err != nil {
		return Release{}, err
	}
	if err := verifyExecutable(dir, signed.SHA256, signed.Size); err != nil {
		return Release{}, err
	}
	return options, nil
}

var errReleaseTooLarge = errors.New("release field exceeds the size limit")

// Apply the same upload and startup policy after verifying signer permissions.
func checkManifest(data []byte, app, kind, id string) (apprelease.Manifest, Release, error) {
	var m apprelease.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return m, Release{}, fmt.Errorf("invalid release manifest: %w", err)
	}
	if m.Schema != 1 || m.App != app || m.Kind != kind || m.Size <= 0 || !namesRelease(id, m) {
		return m, Release{}, errors.New("manifest does not match the app, its kind or the release ID")
	}
	limit, err := apprelease.ReleaseLimit(m.MaxReleaseMB)
	if err != nil {
		return m, Release{}, err
	}
	if m.Size > limit {
		return m, Release{}, errReleaseTooLarge
	}
	options, err := releaseOptions(m)
	return m, options, err
}

// Accept manifest IDs and legacy executable hashes for stored releases.
func namesRelease(id string, manifest apprelease.Manifest) bool {
	return id == apprelease.ID(manifest) || id == manifest.SHA256
}

// releaseOptions checks the same manifest settings on upload and every start.
func releaseOptions(m apprelease.Manifest) (Release, error) {
	if err := apprelease.CheckHelpers(m.Kind, m.Helpers); err != nil {
		return Release{}, err
	}
	limits, err := apprelease.AppLimits(m.Kind, m.MaxRequestBytes, m.RequestTimeout)
	return Release{Helpers: m.Helpers, Limits: limits}, err
}

// verifyExecutable checks the size and hash of a release's executable.
func verifyExecutable(dir, want string, size int64) error {
	f, err := os.Open(filepath.Join(dir, "app"))
	if err != nil {
		return fmt.Errorf("release executable: %w", err)
	}
	defer f.Close()
	hash := sha256.New()
	// Read at most one byte beyond the signed size to detect extra data.
	read, err := io.Copy(hash, io.LimitReader(f, size+1))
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
