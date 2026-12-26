// Package apprelease names an app's, a background service's or a helper's
// release by what its signed manifest asks of a node, so that ghost and
// GoHost give a release the same ID.
package apprelease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
)

// Manifest is what a release's signed manifest asks of a node: the parts of
// it that name the release. The time it was built and the commit it was
// built from are left out, so a build that changes nothing a node acts on
// keeps its ID. A field added later must be omitted when empty, so that the
// IDs of releases without it do not change.
type Manifest struct {
	Schema          int      `json:"schema"`
	App             string   `json:"app"`
	Kind            string   `json:"kind,omitempty"`
	Helpers         []string `json:"helpers,omitempty"`
	MaxRequestBytes int64    `json:"max_request_bytes,omitempty"`
	RequestTimeout  string   `json:"request_timeout,omitempty"`
	// MaxReleaseMB is the largest executable the release asks a node to
	// take in place of its own limit, in MiB, which a node allows up to a
	// ceiling.
	MaxReleaseMB int64  `json:"max_release_mb,omitempty"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
}

// prefix keeps a release ID from matching the hash of anything else.
const prefix = "ghost app release\n"

// ID returns the release's ID: the SHA-256, as hex, of what the manifest
// asks of a node. An executable with new helpers or limits is a new release,
// where the SHA-256 of the executable alone, which older nodes take as the
// ID, would name the release that is already running.
func ID(m Manifest) string {
	// A struct of strings, numbers and a list of strings always encodes.
	data, _ := json.Marshal(m)
	sum := sha256.Sum256(append([]byte(prefix), data...))
	return hex.EncodeToString(sum[:])
}

// IDs is the value of a node's release_ids status field when it takes the
// IDs ID gives. A node without it takes the SHA-256 of the executable.
const IDs = "manifest"

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName checks a single release ID, service, helper or volume name.
func ValidName(name string) bool { return validName.MatchString(name) }
