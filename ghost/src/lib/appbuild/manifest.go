// Package appbuild builds, signs and tags app releases for deployment.
package appbuild

import (
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

// Manifest records node requirements and build provenance. ghost build signs it
// alongside the executable.
type Manifest struct {
	// Exclude build metadata so identical rebuilds keep the same ID.
	apprelease.Manifest
	GoVersion   string    `json:"go_version,omitempty"`
	VCSRevision string    `json:"vcs_revision"`
	VCSDirty    bool      `json:"vcs_dirty"`
	BuiltAt     time.Time `json:"built_at"`
}

// ID hashes the executable identity, helpers and node requirements.
func (m Manifest) ID() string {
	return apprelease.ID(m.Manifest)
}

// IDOn falls back to the executable hash for older nodes.
func (m Manifest) IDOn(status nodeclient.Status) string {
	if status.ReleaseIDs == apprelease.IDs {
		return m.ID()
	}
	return m.SHA256
}
