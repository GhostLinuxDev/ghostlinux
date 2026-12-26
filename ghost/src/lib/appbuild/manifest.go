// Package appbuild is an app's release as ghost builds and deploys it: the
// build that makes it, its manifest and ID, the Git tag that marks it, and
// the signed deploy intent and config that activate it on a node.
package appbuild

import (
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

// Manifest describes an app's release: what it asks of a node, and how
// and from what it was built. ghost build writes it, signed, beside the
// executable.
type Manifest struct {
	// The node uses these fields for the release ID. Build metadata stays
	// outside the ID so rebuilding the same executable keeps its identity.
	apprelease.Manifest
	GoVersion   string    `json:"go_version,omitempty"`
	VCSRevision string    `json:"vcs_revision"`
	VCSDirty    bool      `json:"vcs_dirty"`
	BuiltAt     time.Time `json:"built_at"`
}

// ID is the release's ID: the SHA-256 of what its manifest asks of a
// node, which changes with its executable, helpers or limits.
func (m Manifest) ID() string {
	return apprelease.ID(m.Manifest)
}

// IDOn is the release's ID on the node whose status is given: its
// ID, or the SHA-256 of its executable on a node from before nodes
// took those.
func (m Manifest) IDOn(status nodeclient.Status) string {
	if status.ReleaseIDs == apprelease.IDs {
		return m.ID()
	}
	return m.SHA256
}
