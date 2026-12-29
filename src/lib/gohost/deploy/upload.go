package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

const (
	// max_release_mb can override the default executable limit.
	maxUpload = apprelease.DefaultReleaseBytes
	// uploadUnit is the size a client has uploadTimeout to send.
	uploadUnit = 16 << 20
	// Reserve space for metadata and multipart framing.
	maxUploadFields = 128 << 10
)

// Override API deadlines to allow uploads at about 1.1 Mbit/s.
var uploadTimeout = 2 * time.Minute

// Allow one timeout per upload unit, with a minimum of one.
func uploadWaitFor(size int64) time.Duration {
	if size <= uploadUnit {
		return uploadTimeout
	}
	return time.Duration(float64(uploadTimeout) * float64(size) / uploadUnit)
}

func tryLockUpload(w http.ResponseWriter) bool {
	if uploading.TryLock() {
		return true
	}
	fail(w, 409, "upload_busy", "an upload is in progress; try again when it has finished")
	return false
}

func (node *Server) upload(s *Store, w http.ResponseWriter, r *http.Request) {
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
	if !tryLockUpload(w) {
		return
	}
	defer uploading.Unlock()
	// Publish the streamed files only after verification.
	dir, err := s.stageRelease()
	if err != nil {
		s.record(id, "could not stage upload")
		log.Printf("GoHost deploy: stage %s release %s: %v", app, id, err)
		fail(w, 500, "storage", "could not stage release")
		return
	}
	defer os.RemoveAll(dir)
	files, ok := node.readRelease(s, w, r, dir, app, id)
	if !ok {
		s.record(id, "upload rejected")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkReleaseLayout(id) == nil {
		s.record(id, "upload verified, already stored")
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
			s.record(id, "could not make room for upload")
			log.Printf("GoHost deploy: make room for %s release %s: %v", s.App, id, err)
			fail(w, 500, "storage", "could not remove the previous release")
			return
		}
	}
	err = s.publishRelease(id, dir, files)
	if err != nil {
		s.record(id, "could not publish upload")
		log.Printf("GoHost deploy: publish %s release %s: %v", app, id, err)
		fail(w, 500, "storage", "could not stage release")
		return
	}
	s.record(id, "upload verified and stored")
	w.WriteHeader(http.StatusCreated)
}

// Stream to dir, check the signed metadata and write HTTP errors on failure.
func (node *Server) readRelease(s *Store, w http.ResponseWriter, r *http.Request, dir, app, id string) (map[string][]byte, bool) {
	executable := &diskField{path: filepath.Join(dir, "app"), mode: 0755}
	sizes := map[string]int64{"app": maxUpload, "manifest": 64 << 10, "signature": ed25519.SignatureSize}
	limits := &fieldLimits{sizes: sizes, timeout: uploadWaitFor(maxUpload), disk: map[string]*diskField{"app": executable}}
	limits.before = func(name string, files map[string][]byte) error {
		if name != "app" || files["manifest"] == nil || files["signature"] == nil {
			return nil
		}
		return s.applyUploadLimit(w, limits, files)
	}
	extendUploadDeadlines(w, limits.timeout)
	r.Body = http.MaxBytesReader(w, r.Body, apprelease.MaxReleaseMB<<20+maxUploadFields)
	files, ok := readFields(w, r, limits)
	if !ok {
		return nil, false
	}
	if len(files) != len(sizes) || !s.signedBy(files["manifest"], files["signature"]) {
		fail(w, 400, "signature", "release signature could not be verified")
		return nil, false
	}
	manifest, _, err := checkManifest(files["manifest"], app, s.Kind, id)
	if errors.Is(err, errReleaseTooLarge) {
		fail(w, 413, "too_large", err.Error())
		return nil, false
	}
	if err != nil {
		fail(w, 400, "manifest", err.Error())
		return nil, false
	}
	if executable.size != manifest.Size || executable.sha256 != manifest.SHA256 {
		fail(w, 400, "manifest", "uploaded executable does not match its signed size or SHA-256")
		return nil, false
	}
	// Refused here, with the helper's name, and not when the release starts.
	missing := node.missingHelper(manifest.Helpers)
	if missing != "" {
		fail(w, 409, "helper_missing", fmt.Sprintf("the release lists the helper %s, which this node does not have: deploy the helper first", missing))
		return nil, false
	}
	return files, true
}

// Only an authenticated manifest sent first can raise the limit. Older clients
// send binaries first. Recheck the complete release after the last part.
func (s *Store) applyUploadLimit(w http.ResponseWriter, limits *fieldLimits, files map[string][]byte) error {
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
	limits.sizes["app"] = size
	limits.timeout = uploadWaitFor(size)
	extendUploadDeadlines(w, limits.timeout)
	return nil
}
