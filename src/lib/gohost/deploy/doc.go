// Package deploy implements the authenticated node API and the release store
// for the HTTP app, background services and executable helpers.
//
// # Upload and selection
//
// An upload streams the executable to releases/.upload-* on the same
// filesystem as the final release. The server checks the deploy signature,
// manifest and executable before publishing the directory by rename. A
// published release is available for activation. Upload alone never changes
// what runs. Startup removes abandoned staging directories.
//
// Activation consumes a signed, single-use intent for a release and its
// configuration. The server reports "activating" while the activator checks
// the candidate. Apps must pass a health check, services must stay running
// for their settling period, and helpers are verified without running them.
// The activator calls persist to record the selection and promote staged
// settings. A rejected candidate leaves the old workload in service.
//
// # Rollback and recovery
//
// The selection file names the current release and, when available, one
// previous release. A rollback activates a retained release through the same
// API. Revert handles a running app that repeatedly crashes. After a durable
// selection, pruning keeps the active release and one distinct predecessor.
// Services and helpers also make room before publication, keeping the live
// release and the incoming one. A failed directory sync after rename leaves
// the new selection visible, so activation skips pruning in that case.
//
// Selected checks the on-disk layout at boot. Trust.Release rechecks the
// signature and executable before use, including after a restart. If the
// selection is unusable the API stays available. Status distinguishes the
// selected release from the running one and reports the startup error so
// an operator can deploy again or roll back.
package deploy
