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

// Manifest binds file sizes and SHA-256 hashes to a release version or local build
// name under an authorized signature.
type Manifest struct {
	Version Version `json:"version,omitzero"`
	// Build identifies local builds, which bypass version ordering.
	Build string `json:"build,omitempty"`
	// Ghost is the minimum CLI version for enrolment and upgrades.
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

// Validate requires a version or build name exclusively, a minimum ghost version
// and at least one uniquely named file with size and SHA-256.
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

// Name formats a release version or local build name for display.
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

// Check verifies file name, size and SHA-256, reading at most one byte beyond the
// declared size.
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

// AllowsGhost checks CLI compatibility for enrolment and upgrades.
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

// SignManifest validates and signs manifest.json. Readers authorize the signer.
func SignManifest(manifest Manifest, signer keys.Signer) ([]byte, error) {
	err := manifest.Validate()
	if err != nil {
		return nil, err
	}
	return seal(keys.ReleasePrefix, manifest, signer)
}

// OpenManifest verifies the authorized signature. For channel downloads, use
// Channel.OpenManifest to check the referenced file and version too.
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

// HashFile returns the hex SHA-256 used in manifests and channels.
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
