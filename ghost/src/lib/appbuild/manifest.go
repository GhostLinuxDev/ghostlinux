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
	Schema int    `json:"schema"`
	App    string `json:"app"`
	Kind   string `json:"kind,omitempty"`
	// Helpers are the helpers an app's release may run on a node.
	Helpers []string `json:"helpers,omitempty"`
	// MaxRequestBytes and RequestTimeout are the limits on a request the
	// app asks a node's proxy for, in place of its own.
	MaxRequestBytes int64  `json:"max_request_bytes,omitempty"`
	RequestTimeout  string `json:"request_timeout,omitempty"`
	// MaxReleaseMB is the largest executable the release asks a node to
	// take, in MiB, in place of its own limit.
	MaxReleaseMB int64     `json:"max_release_mb,omitempty"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	GoVersion    string    `json:"go_version,omitempty"`
	VCSRevision  string    `json:"vcs_revision"`
	VCSDirty     bool      `json:"vcs_dirty"`
	BuiltAt      time.Time `json:"built_at"`
}

// ID is the release's ID: the SHA-256 of what its manifest asks of a
// node, which changes with its executable, helpers or limits.
func (m Manifest) ID() string {
	return apprelease.ID(apprelease.Manifest{
		Schema: m.Schema, App: m.App, Kind: m.Kind, Helpers: m.Helpers,
		MaxRequestBytes: m.MaxRequestBytes, RequestTimeout: m.RequestTimeout, MaxReleaseMB: m.MaxReleaseMB,
		SHA256: m.SHA256, Size: m.Size,
	})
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
