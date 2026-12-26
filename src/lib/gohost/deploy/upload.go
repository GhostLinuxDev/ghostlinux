package deploy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

const (
	// maxUpload bounds the executable of an app, a background service or a
	// helper, unless its manifest sets max_release_mb. Few need more.
	maxUpload = 64 << 20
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
		size, err := ReleaseLimit(signed.MaxReleaseMB)
		if err != nil {
			return err
		}
		sizes["app"] = size
		limits.timeout = uploadWaitFor(size)
		extendUploadDeadlines(w, limits.timeout)
		return nil
	}
	extendUploadDeadlines(w, limits.timeout)
	r.Body = http.MaxBytesReader(w, r.Body, MaxReleaseMB<<20+maxUploadFields)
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
	limit, err := ReleaseLimit(manifest.MaxReleaseMB)
	if err != nil {
		fail(w, 400, "manifest", err.Error())
		return
	}
	if manifest.Size > limit {
		fail(w, 413, "too_large", "release field exceeds the size limit")
		return
	}
	err = checkHelpers(s.Kind, manifest.Helpers)
	if err != nil {
		fail(w, 400, "manifest", err.Error())
		return
	}
	_, err = AppLimits(s.Kind, manifest.MaxRequestBytes, manifest.RequestTimeout)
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

// fieldLimits are the limits on the fields of a multipart upload: the size of
// each, by name, and the time to send them all. before, if set, is called
// before each field is read, with the fields read so far, and may change the
// limits; an error from it refuses the upload's manifest. A field in disk
// is written to its file in place of memory.
type fieldLimits struct {
	sizes   map[string]int64
	timeout time.Duration
	before  func(name string, files map[string][]byte) error
	disk    map[string]*diskField
}

// diskField is a field of an upload written to the file at path, with mode.
// readFields sets its size and SHA-256, as hex, once it has arrived.
type diskField struct {
	path   string
	mode   os.FileMode
	size   int64
	sha256 string
}

// writeFailure is a failure to write a field to disk, where other failures
// in reading a field are the client's.
type writeFailure struct{ error }

// failingWriter marks the failures of w as writeFailures.
type failingWriter struct{ w io.Writer }

func (f failingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		return n, writeFailure{err}
	}
	return n, nil
}

// readToDisk writes part to field's file, up to limit and one byte more to
// show that it is too large, and returns how much it read.
func readToDisk(part io.Reader, field *diskField, limit int64) (int64, error) {
	f, err := os.OpenFile(field.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, field.mode)
	if err != nil {
		return 0, writeFailure{err}
	}
	defer f.Close()
	hash := sha256.New()
	read, err := io.Copy(io.MultiWriter(failingWriter{f}, hash), io.LimitReader(part, limit+1))
	if err != nil {
		return read, err
	}
	err = f.Sync()
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		return read, writeFailure{err}
	}
	field.size, field.sha256 = read, hex.EncodeToString(hash.Sum(nil))
	return read, nil
}

// readFields reads the fields of a multipart upload, each up to its size in
// limits. It answers the request and returns false if the upload cannot be
// read, or has a field that is unknown, repeated or too large. A caller
// checks that every field arrived: one written to disk is nil in the map.
func readFields(w http.ResponseWriter, r *http.Request, limits *fieldLimits) (map[string][]byte, bool) {
	parts, err := r.MultipartReader()
	if err != nil {
		fail(w, 400, "multipart", "expected a multipart release")
		return nil, false
	}
	files := map[string][]byte{}
	seen := map[string]bool{}
	for {
		part, err := parts.NextPart()
		if errors.Is(err, io.EOF) {
			return files, true
		}
		if err != nil {
			invalidUpload(w, err, limits.timeout)
			return nil, false
		}
		name := part.FormName()
		_, known := limits.sizes[name]
		if !known || seen[name] {
			fail(w, 400, "multipart", "unexpected or duplicate release field")
			return nil, false
		}
		seen[name] = true
		if limits.before != nil {
			err = limits.before(name, files)
			if err != nil {
				fail(w, 400, "manifest", err.Error())
				return nil, false
			}
		}
		limit := limits.sizes[name]
		field := limits.disk[name]
		if field != nil {
			read, err := readToDisk(part, field, limit)
			var failure writeFailure
			if errors.As(err, &failure) {
				log.Printf("GoHost deploy: write upload field %s: %v", name, err)
				fail(w, 500, "storage", "could not stage release")
				return nil, false
			}
			if err != nil {
				invalidUpload(w, err, limits.timeout)
				return nil, false
			}
			if read > limit {
				fail(w, 413, "too_large", "release field exceeds the size limit")
				return nil, false
			}
			// It arrived, and its contents are on the disk.
			files[name] = nil
			continue
		}
		data, err := io.ReadAll(io.LimitReader(part, limit+1))
		if err != nil {
			invalidUpload(w, err, limits.timeout)
			return nil, false
		}
		if int64(len(data)) > limit {
			fail(w, 413, "too_large", "release field exceeds the size limit")
			return nil, false
		}
		files[name] = data
	}
}

// makeRoom deletes every release of a background service or a helper but
// its live one, before another is uploaded. Each keeps at most two releases on
// the disk, its live one and one other, which is the new upload until it is
// activated and the previous release after that. The caller holds mu.
func (s *Server) makeRoom() error {
	current, previous, err := s.selection()
	if errors.Is(err, fs.ErrNotExist) {
		current, previous, err = "", "", nil
	}
	if err != nil && s.running != "" {
		return err
	}
	live := s.running
	if live == "" {
		live = current
	}
	if previous != "" && previous != live {
		// The selection must not name a release that is gone.
		_, err = s.saveSelection([2]string{current})
		if err != nil {
			return err
		}
	}
	err = s.pruneReleases([2]string{live})
	if errors.Is(err, fs.ErrNotExist) {
		// The service's first release.
		return nil
	}
	return err
}

// extendUploadDeadlines gives this request longer than the rest of the API,
// leaving time to store the release and respond.
func extendUploadDeadlines(w http.ResponseWriter, timeout time.Duration) {
	control := http.NewResponseController(w)
	deadline := time.Now().Add(timeout)
	err := control.SetReadDeadline(deadline)
	if err != nil {
		log.Printf("GoHost deploy: extend upload read deadline: %v", err)
	}
	err = control.SetWriteDeadline(deadline.Add(15 * time.Second))
	if err != nil {
		log.Printf("GoHost deploy: extend upload write deadline: %v", err)
	}
}

// removeAbandonedUploads deletes staging folders left by an upload that a
// restart interrupted. Call it only before uploads are accepted.
func (s *Server) removeAbandonedUploads() error {
	releases := filepath.Join(s.Root, "releases")
	entries, err := os.ReadDir(releases)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), stagingPrefix) {
			continue
		}
		log.Printf("GoHost deploy: removing abandoned upload %s", entry.Name())
		failures = append(failures, os.RemoveAll(filepath.Join(releases, entry.Name())))
	}
	return errors.Join(failures...)
}

func invalidUpload(w http.ResponseWriter, err error, timeout time.Duration) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, 413, "too_large", "upload exceeds the size limit")
		return
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		fail(w, 408, "upload_timeout", fmt.Sprintf("upload did not finish within %s", timeout))
		return
	}
	fail(w, 400, "multipart", "could not read release fields")
}

// stageRelease makes a staging folder for an upload in the store's
// releases, which removeAbandonedUploads removes if a restart interrupts it.
func (s *Server) stageRelease() (string, error) {
	releases := filepath.Join(s.Root, "releases")
	// A service's store is made with its first release.
	err := os.MkdirAll(releases, 0755)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(releases, stagingPrefix+"*")
	if err != nil {
		return "", err
	}
	err = os.Chmod(dir, 0755)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// publishRelease writes the manifest and signature beside the executable in
// the staging folder dir, and makes the folder the release id.
func (s *Server) publishRelease(id, dir string, files map[string][]byte) error {
	defer s.diskChanged()
	releases := filepath.Join(s.Root, "releases")
	for field, name := range map[string]string{"manifest": "manifest.json", "signature": "manifest.sig"} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		_, err = f.Write(files[field])
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	err := storage.SyncDir(dir)
	if err != nil {
		return err
	}
	final := filepath.Join(releases, id)
	// The caller found no usable release here. Remove any damaged copy, which
	// would block the rename.
	err = os.RemoveAll(final)
	if err != nil {
		return err
	}
	if err := os.Rename(dir, final); err != nil {
		return err
	}
	return storage.SyncDir(releases)
}
