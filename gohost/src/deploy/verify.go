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
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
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
	if !releaseID.MatchString(id) {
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
	err = checkHelpers(t.Kind, signed.Helpers)
	if err != nil {
		return Release{}, err
	}
	limits, err := AppLimits(t.Kind, signed.MaxRequestBytes, signed.RequestTimeout)
	if err != nil {
		return Release{}, err
	}
	limit, err := ReleaseLimit(t.Kind, signed.MaxReleaseMB)
	if err != nil {
		return Release{}, err
	}
	err = verifyExecutable(dir, signed.SHA256, signed.Size, limit)
	if err != nil {
		return Release{}, err
	}
	return Release{Helpers: signed.Helpers, Limits: limits}, nil
}

// namesRelease reports whether id names the release of the signed manifest:
// the ID apprelease gives it, or the SHA-256 of its executable, the ID a
// release had before, which a node keeps releases from then by.
func namesRelease(id string, manifest apprelease.Manifest) bool {
	return id == apprelease.ID(manifest) || id == manifest.SHA256
}

// CheckVolume checks the volume a deploy intent names for a store of kind:
// the name the host's provider gave the volume, which is the serial number
// of its disk. A helper never runs, and uses the volume of the app that
// runs it.
func CheckVolume(kind, volume string) error {
	if volume == "" {
		return nil
	}
	if kind == KindHelper {
		return errors.New("a helper names no volume: it uses the volume of the app that runs it")
	}
	if !releaseID.MatchString(volume) {
		return errors.New("volume must be the name of an attached volume: letters, digits, dots, hyphens and underscores")
	}
	return nil
}

// The most an app's release may ask for in place of the proxy's limits on a
// request. A node gives a release no more than these whatever it signs.
const (
	MaxRequestBytes   = 8 << 30
	MaxRequestTimeout = 3 * time.Hour
)

// AppLimits checks the limits on a request that a manifest of kind asks
// for, as it writes them, and returns them. Only the app's may ask for any:
// no request reaches a background service or a helper. Zero and "" ask for none.
func AppLimits(kind string, maxBytes int64, timeout string) (contact.Limits, error) {
	if maxBytes == 0 && timeout == "" {
		return contact.Limits{}, nil
	}
	if kind != "" {
		return contact.Limits{}, errors.New("only an app's release may set request limits")
	}
	if maxBytes < 0 || maxBytes > MaxRequestBytes {
		return contact.Limits{}, fmt.Errorf("max_request_bytes must be at most %d", int64(MaxRequestBytes))
	}
	limits := contact.Limits{MaxRequestBytes: maxBytes}
	if timeout != "" {
		length, err := time.ParseDuration(timeout)
		if err != nil || length < time.Second || length > MaxRequestTimeout {
			return contact.Limits{}, fmt.Errorf("request_timeout must be between 1s and %s", MaxRequestTimeout)
		}
		limits.RequestTimeout = length
	}
	return limits, nil
}

// MaxReleaseMB is the most a release may ask for, in MiB, in place of a
// node's limit on the size of its executable. It is generous, as raising it
// takes a new GoHost on every node. The node grows its boot disk to fill the
// disk, which keeps a few releases of each app.
const MaxReleaseMB = 500

// ReleaseLimit checks the limit on its executable's size, in MiB, that a
// manifest of kind asks for, and returns the limit that applies, in bytes:
// the one it asks for, or the node's own for kind when it asks for none.
func ReleaseLimit(kind string, mb int64) (int64, error) {
	if mb < 0 || mb > MaxReleaseMB {
		return 0, fmt.Errorf("max_release_mb must be a number of MiB up to %d", MaxReleaseMB)
	}
	if mb != 0 {
		return mb << 20, nil
	}
	if kind != "" {
		return maxServiceUpload, nil
	}
	return maxUpload, nil
}

// MaxHelpers is how many helpers an app release may list.
const MaxHelpers = 8

// checkHelpers checks the helpers a manifest of kind lists. Only the app's
// may list any: a background service or a helper runs none.
func checkHelpers(kind string, helpers []string) error {
	if len(helpers) == 0 {
		return nil
	}
	if kind != "" {
		return errors.New("only an app's release may list helpers")
	}
	if len(helpers) > MaxHelpers {
		return fmt.Errorf("a release may list at most %d helpers", MaxHelpers)
	}
	seen := map[string]bool{}
	for _, name := range helpers {
		if !releaseID.MatchString(name) || seen[name] {
			return errors.New("the manifest's helpers must be the names of helpers, each listed once")
		}
		seen[name] = true
	}
	return nil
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
