// Package apprelease gives ghost and GoHost a common release ID for apps, services
// and helpers.
package apprelease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
)

// Manifest includes only fields affecting node behavior. Exclude build metadata
// and omit new fields when empty to preserve existing release IDs.
type Manifest struct {
	Schema          int      `json:"schema"`
	App             string   `json:"app"`
	Kind            string   `json:"kind,omitempty"`
	Helpers         []string `json:"helpers,omitempty"`
	MaxRequestBytes int64    `json:"max_request_bytes,omitempty"`
	RequestTimeout  string   `json:"request_timeout,omitempty"`
	// MaxReleaseMB requests an executable limit in MiB within node limits.
	MaxReleaseMB int64  `json:"max_release_mb,omitempty"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
}

// prefix keeps a release ID from matching the hash of anything else.
const prefix = "ghost app release\n"

// ID hashes manifest requirements as hex SHA-256 so changing helpers or limits
// creates a new release even with the same executable.
func ID(m Manifest) string {
	// A struct of strings, numbers and a list of strings always encodes.
	data, _ := json.Marshal(m)
	sum := sha256.Sum256(append([]byte(prefix), data...))
	return hex.EncodeToString(sum[:])
}

// IDs marks manifest-based release_ids. Older nodes use the executable hash.
const IDs = "manifest"

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName checks a single release ID, service, helper or volume name.
func ValidName(name string) bool { return validName.MatchString(name) }
