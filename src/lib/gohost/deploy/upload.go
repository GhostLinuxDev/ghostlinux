package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

const (
	// maxUpload bounds the executable of an app, a background service or a
	// helper, unless its manifest sets max_release_mb. Few need more.
	maxUpload = apprelease.DefaultReleaseBytes
	// uploadUnit is the size a client has uploadTimeout to send.
	uploadUnit = 16 << 20
	// maxUploadFields is room in a request for the manifest, the signature
	// and the multipart framing.
	maxUploadFields = 128 << 10
	stagingPrefix   = ".upload-"
)

// uploadTimeout is how long a client has to send each uploadUnit of a
// release or a system upgrade, which fits at about 1.1 Mbit/s. It replaces
// the server's shorter timeouts.
var uploadTimeout = 2 * time.Minute

// uploadWaitFor is how long a client has to send a release whose executable
// may be as large as size: uploadTimeout for each uploadUnit, and at least
// uploadTimeout.
func uploadWaitFor(size int64) time.Duration {
	if size <= uploadUnit {
		return uploadTimeout
	}
	return time.Duration(float64(uploadTimeout) * float64(size) / uploadUnit)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sha256")
	if !digest.MatchString(id) {
		fail(w, 400, "invalid_release", "expected a SHA-256 release ID")
		return
	}
	app := s.appName()
	if app == "" {
		failNotSetUp(w)
		return
	}
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "another release is being uploaded; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	// The executable is written to a staging folder as it arrives, and never
	// held in memory. The folder becomes the release once it is checked, and
	// is removed otherwise.
	dir, err := s.stageRelease()
	if err != nil {
		log.Printf("GoHost deploy: stage %s release %s: %v", app, id, err)
		fail(w, 500, "storage", "could not stage release")
		return
	}
	defer os.RemoveAll(dir)
	executable := &diskField{path: filepath.Join(dir, "app"), mode: 0755}
	sizes := map[string]int64{"app": maxUpload, "manifest": 64 << 10, "signature": ed25519.SignatureSize}
	limits := &fieldLimits{sizes: sizes, timeout: uploadWaitFor(maxUpload), disk: map[string]*diskField{"app": executable}}
	// A signed manifest sent before the executable may set its limit, and
	// the time to send it. One sent after it, as an older ghost sends it,
	// leaves the executable to the store's own limit.
	limits.before = func(name string, files map[string][]byte) error {
		if name != "app" || files["manifest"] == nil || files["signature"] == nil {
			return nil
		}
		// A manifest that cannot be read or verified is refused once every
		// field has arrived.
		if !s.signedBy(files["manifest"], files["signature"]) {
			return nil
		}
		var signed apprelease.Manifest
		err := json.Unmarshal(files["manifest"], &signed)
		if err != nil {
			return nil
		}
		size, err := apprelease.ReleaseLimit(signed.MaxReleaseMB)
		if err != nil {
			return err
		}
		sizes["app"] = size
		limits.timeout = uploadWaitFor(size)
		extendUploadDeadlines(w, limits.timeout)
		return nil
	}
	extendUploadDeadlines(w, limits.timeout)
	r.Body = http.MaxBytesReader(w, r.Body, apprelease.MaxReleaseMB<<20+maxUploadFields)
	files, ok := readFields(w, r, limits)
	if !ok {
		return
	}
	if len(files) != len(sizes) || !s.signedBy(files["manifest"], files["signature"]) {
		fail(w, 400, "signature", "release signature could not be verified")
		return
	}
	var manifest apprelease.Manifest
	err = json.Unmarshal(files["manifest"], &manifest)
	if err != nil ||
		manifest.Schema != 1 || manifest.App != app || manifest.Kind != s.Kind ||
		manifest.Size <= 0 || manifest.Size != executable.size || executable.sha256 != manifest.SHA256 ||
		!namesRelease(id, manifest) {
		fail(w, 400, "manifest", "manifest does not match the binary, app, kind, or release ID")
		return
	}
	limit, err := apprelease.ReleaseLimit(manifest.MaxReleaseMB)
	if err != nil {
		fail(w, 400, "manifest", err.Error())
		return
	}
	if manifest.Size > limit {
		fail(w, 413, "too_large", "release field exceeds the size limit")
		return
	}
	_, err = releaseOptions(manifest)
	if err != nil {
		fail(w, 400, "manifest", err.Error())
		return
	}
	// Refused here, with the helper's name, and not when the release starts.
	missing := s.missingHelper(manifest.Helpers)
	if missing != "" {
		fail(w, 409, "helper_missing", fmt.Sprintf("the release lists the helper %s, which this node does not have: deploy the helper first", missing))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkRelease(id) == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	if s.result.State == "activating" {
		fail(w, 409, "activation_busy", "wait for the current activation before uploading another release")
		return
	}
	if s.Kind != "" {
		err := s.makeRoom()
		if err != nil {
			log.Printf("GoHost deploy: make room for %s release %s: %v", s.App, id, err)
			fail(w, 500, "storage", "could not remove the previous release")
			return
		}
	}
	err = s.publishRelease(id, dir, files)
	if err != nil {
		log.Printf("GoHost deploy: publish %s release %s: %v", app, id, err)
		fail(w, 500, "storage", "could not stage release")
		return
	}
	w.WriteHeader(http.StatusCreated)
}
