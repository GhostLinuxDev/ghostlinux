// Package deploy implements the authenticated node API and release stores
// for apps, services and helpers.
//
// # Upload and selection
//
// Uploads stream to same-filesystem staging directories. After verifying the
// signature, manifest and executable, the server publishes by rename without
// changing the running release. Startup clears abandoned uploads.
//
// Activation consumes a signed, single-use intent binding release and config.
// Apps must pass a health check, services must survive a settling period and
// helpers are verified without running. On success, persist records the
// selection and promotes staged settings. Rejection keeps the old workload.
//
// # Rollback and recovery
//
// Rollback activates a retained release. Revert handles crash loops. Pruning
// keeps one distinct predecessor after a durable switch. Services and helpers
// also make room before publication. If directory sync fails after rename,
// the new selection is visible but pruning must wait.
//
// At boot, Selected checks layout. Trust.Release verifies contents before
// each start. If startup fails, the API stays available and status reports
// the error alongside the selected and running releases.
package deploy
