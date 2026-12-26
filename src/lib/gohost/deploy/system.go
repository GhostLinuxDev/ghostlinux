package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

const maxSystemUpload = 32 << 20

// RestartDelay is how long the node waits to restart after accepting a boot
// file or a restart, so that its answer reaches ghost first. Tests shorten it.
var RestartDelay = 250 * time.Millisecond

var (
	errNotSystemPair = errors.New("expected a Linux bzImage and a gzip-compressed initramfs")
	errRestarting    = errors.New("the node is restarting")
	errActivating    = errors.New("an activation is in progress")
)

// canTry returns why the node cannot try a new kernel and initramfs now, or
// nil if it can. Call it with uploading and s.mu held.
func (s *Server) canTry(kernel, initramfs []byte) error {
	if !bootfiles.IsSystemPair(kernel, initramfs) {
		return errNotSystemPair
	}
	if s.restarting {
		return errRestarting
	}
	if s.result.State == "activating" {
		return errActivating
	}
	return nil
}

// tryPair asks PID 1 to check and commit the exact bytes the manager checked.
func (s *Server) tryPair(name string, kernel, initramfs, manifest []byte, proof intent.Signed) error {
	if s.Install == nil {
		return errors.New("boot installer unavailable")
	}
	if err := s.Install(kernel, initramfs, manifest, proof); err != nil {
		return err
	}
	s.restarting = true
	log.Printf("GoHost deploy: stored %s; restarting to run it", name)
	time.AfterFunc(RestartDelay, s.Restart)
	return nil
}

// TryRelease puts a release's kernel and initramfs in place for GRUB to boot
// once together, and restarts the node, as the update client asks in the
// node's window. It refuses while an upload or an activation is under way.
func (s *Server) TryRelease(kernel, initramfs []byte) error {
	if !uploading.TryLock() {
		return errors.New("an upload is in progress")
	}
	defer uploading.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.canTry(kernel, initramfs)
	if err != nil {
		return err
	}
	return s.tryPair("a release's kernel and initramfs", kernel, initramfs, nil, intent.Signed{})
}

// maxManifestUpload bounds a release's manifest.
const maxManifestUpload = 256 << 10

// upgradeRelease installs a project release or a local build that ghost
// upgrade sends: its signed manifest, its kernel and its initramfs, which the
// node boots once together. It is the only way to replace a node's system: the
// kernel and GoHost are built and tested as a pair, and go together. A
// statement signed for this host's one-time value names the manifest, so the
// upload cannot be replayed or sent to another host, and Release checks the
// manifest's own signature, that a release is newer than the node runs, and
// the files against it. The node keeps its current files until it is up on
// the new ones; if they do not boot, the next boot runs the current ones.
func (s *Server) upgradeRelease(w http.ResponseWriter, r *http.Request) {
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "another upload is in progress; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	timeout := uploadWaitFor(2 * maxSystemUpload)
	extendUploadDeadlines(w, timeout)
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxSystemUpload+maxManifestUpload+maxUploadFields)
	sizes := map[string]int64{"manifest": maxManifestUpload, "kernel": maxSystemUpload, "initramfs": maxSystemUpload, "statement": 4096}
	limits := &fieldLimits{sizes: sizes, timeout: timeout}
	files, ok := readFields(w, r, limits)
	if !ok {
		return
	}
	manifest, kernel, initramfs := files["manifest"], files["kernel"], files["initramfs"]
	var request intent.Signed
	err := json.Unmarshal(files["statement"], &request)
	if err != nil || len(manifest) == 0 || len(kernel) == 0 || len(initramfs) == 0 {
		fail(w, 400, "multipart", "expected a release's manifest, kernel and initramfs, and a signed statement")
		return
	}
	statement, err := verifyStatement(s.Keyring.Keys(keys.ScopeRelease, ""), request.VerifySystem)
	if err != nil {
		fail(w, 403, "statement", err.Error())
		return
	}
	sum := sha256.Sum256(manifest)
	if statement.Component != intent.ComponentRelease || statement.SHA256 != hex.EncodeToString(sum[:]) || statement.Size != int64(len(manifest)) {
		fail(w, 400, "statement", "system update statement does not match the release's manifest")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.canTry(kernel, initramfs)
	switch {
	case errors.Is(err, errNotSystemPair):
		fail(w, 400, "file", err.Error())
		return
	case errors.Is(err, errRestarting):
		failRestarting(w)
		return
	case err != nil:
		fail(w, 409, "activation_busy", "wait for the current activation before replacing the node's system")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "system update statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	name, err := s.Release(manifest, kernel, initramfs)
	if err != nil {
		fail(w, 400, "release", err.Error())
		return
	}
	err = s.tryPair(name, kernel, initramfs, manifest, request)
	if errors.Is(err, syscall.ENOSPC) {
		fail(w, 507, "storage", "the boot disk has no room for the release")
		return
	}
	if err != nil {
		log.Printf("GoHost deploy: store %s: %v", name, err)
		fail(w, 500, "storage", "could not store the release")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"component": intent.ComponentRelease, "release": name})
}

// failRestarting answers a request that arrives after the node has agreed to
// restart.
func failRestarting(w http.ResponseWriter) {
	fail(w, 409, "restarting", "the node is restarting")
}
