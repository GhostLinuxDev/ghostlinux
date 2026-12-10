package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// A Manifest lists a release's files. A node trusts a file only when its
// SHA-256 and size are in a manifest signed by a key that may sign releases.
// A project release has a version. A local build, which ghost upgrade --local
// sends from what make image built, has a build name in its place.
type Manifest struct {
	Version Version `json:"version,omitzero"`
	// Build names a local build, such as local-3f2a9c81d0e4. It has no
	// version, so a node takes it whatever it runs, and any release
	// replaces it.
	Build string `json:"build,omitempty"`
	// Ghost is the oldest ghost, vMAJOR.MINOR.PATCH, that can enrol and
	// upgrade nodes running this release.
	Ghost string `json:"ghost"`
	Files []File `json:"files"`
	// Signer is the key that signed the manifest, when it was opened.
	Signer keys.PublicKey `json:"-"`
}

// A File is one file of a release.
type File struct {
	// Name is the file's name in the release, such as bzImage.
	Name string `json:"name"`
	// SHA256 is the file's SHA-256, as 64 lowercase hex digits.
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Validate checks that the manifest is well formed: a version or a build
// name but not both, the oldest ghost, and at least one file, each named once
// with a plain name, a SHA-256 and a size.
func (m *Manifest) Validate() error {
	if m.Version.IsZero() == (m.Build == "") {
		return errors.New("the manifest needs a version or a build name, not both")
	}
	if m.Build != "" && !validBuild(m.Build) {
		return fmt.Errorf("the manifest's build name %q is invalid", m.Build)
	}
	_, err := parseGhost(m.Ghost)
	if err != nil {
		return fmt.Errorf("the manifest's oldest ghost: %w", err)
	}
	if len(m.Files) == 0 {
		return errors.New("the manifest has no files")
	}
	for i, file := range m.Files {
		if file.Name == "" || file.Name == "." || file.Name == ".." || strings.ContainsAny(file.Name, "/\\\x00") {
			return fmt.Errorf("file %d of the manifest has an invalid name %q", i+1, file.Name)
		}
		for _, other := range m.Files[:i] {
			if other.Name == file.Name {
				return fmt.Errorf("the manifest names %s twice", file.Name)
			}
		}
		if !isSHA256(file.SHA256) {
			return fmt.Errorf("the manifest's SHA-256 of %s is invalid", file.Name)
		}
		if file.Size <= 0 {
			return fmt.Errorf("the manifest's size of %s is invalid", file.Name)
		}
	}
	return nil
}

// validBuild reports whether name is a build name: up to 64 letters, digits,
// dots, dashes and underscores.
func validBuild(name string) bool {
	if len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Name names what the manifest lists, for a person to read: release
// 2026.12.4, or build local-3f2a9c81d0e4.
func (m *Manifest) Name() string {
	if m.Build != "" {
		return "build " + m.Build
	}
	return "release " + m.Version.String()
}

// File returns the manifest's entry for name.
func (m *Manifest) File(name string) (File, bool) {
	for _, file := range m.Files {
		if file.Name == name {
			return file, true
		}
	}
	return File{}, false
}

// Check reads the whole of r, the file name of the release, and returns nil
// only if the manifest names it and its size and SHA-256 match. It reads no
// more than one byte past the size the manifest gives.
func (m *Manifest) Check(name string, r io.Reader) error {
	file, found := m.File(name)
	if !found {
		return fmt.Errorf("%s has no file %s", m.Name(), name)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(r, file.Size+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", name, err)
	}
	if n != file.Size {
		return fmt.Errorf("%s of %s is not %d bytes", name, m.Name(), file.Size)
	}
	if hex.EncodeToString(hash.Sum(nil)) != file.SHA256 {
		return fmt.Errorf("%s of %s does not match its SHA-256", name, m.Name())
	}
	return nil
}

// AllowsGhost returns nil if ghost at version can enrol and upgrade nodes
// running this release.
func (m *Manifest) AllowsGhost(version string) error {
	c, err := compareGhost(version, m.Ghost)
	if err != nil {
		return err
	}
	if c < 0 {
		return fmt.Errorf("%s needs ghost %s or later, not %s", m.Name(), m.Ghost, version)
	}
	return nil
}

// SignManifest validates manifest and signs it, and returns manifest.json.
// Whether signer may sign releases is for whoever opens it to check.
func SignManifest(manifest Manifest, signer keys.Signer) ([]byte, error) {
	err := manifest.Validate()
	if err != nil {
		return nil, err
	}
	return seal(keys.ReleasePrefix, manifest, signer)
}

// OpenManifest returns the manifest in data, a manifest.json, if keyring lets
// its signer sign releases. A release fetched through a channel is opened
// with Channel.OpenManifest instead, which also checks it is the one the
// channel names.
func OpenManifest(data []byte, keyring *keys.Keyring) (*Manifest, error) {
	var manifest Manifest
	signer, err := open(data, keys.ReleasePrefix, keyring, &manifest)
	if err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	err = manifest.Validate()
	if err != nil {
		return nil, err
	}
	manifest.Signer = signer
	return &manifest, nil
}

// HashFile returns the SHA-256 of data as hex, as a manifest and a channel
// file write it.
func HashFile(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isSHA256(text string) bool {
	if len(text) != 2*sha256.Size {
		return false
	}
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
