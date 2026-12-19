package deploy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// A verifiedIntent is a deploy intent that one of the host's keys signed.
type verifiedIntent struct {
	intent.Intent
	signer Signer
}

func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sha256")
	if !digest.MatchString(id) {
		fail(w, 400, "invalid_release", "expected a SHA-256 release ID")
		return
	}
	signed, ok := s.readIntent(w, r)
	if !ok || !s.checkActivation(w, signed.Intent) {
		return
	}
	if signed.Release != id {
		fail(w, 403, "intent", "deploy intent names another release")
		return
	}
	s.beginActivation(w, signed)
}

// rollback activates a retained release, which the intent names.
func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	signed, ok := s.readIntent(w, r)
	if !ok || !s.checkActivation(w, signed.Intent) {
		return
	}
	s.beginActivation(w, signed)
}

// readIntent returns the signed intent in a request. It checks the signature,
// the app and its kind, which do not depend on the host's state.
func (s *Server) readIntent(w http.ResponseWriter, r *http.Request) (verifiedIntent, bool) {
	var request intent.Signed
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil && !errors.Is(err, io.EOF) {
		fail(w, 400, "intent", "expected a signed deploy intent")
		return verifiedIntent{}, false
	}
	signed, err := s.verifyIntent(request)
	if err != nil {
		fail(w, 403, "intent", err.Error())
		return signed, false
	}
	app := s.appName()
	if app == "" {
		failNotSetUp(w)
		return signed, false
	}
	if signed.App != app {
		fail(w, 403, "intent", "deploy intent names another app")
		return signed, false
	}
	if signed.Kind != s.Kind {
		fail(w, 403, "intent", "deploy intent is for another kind of release")
		return signed, false
	}
	return signed, true
}

// checkActivation checks the parts of an intent that only an activation or a
// rollback uses: its health check. A background service has no health path,
// and its timeout is how long it must stay up. A helper never runs, and its
// intent has the same form as a service's.
func (s *Server) checkActivation(w http.ResponseWriter, signed intent.Intent) bool {
	if signed.Remove {
		fail(w, 403, "intent", "deploy intent asks for a removal")
		return false
	}
	duration, err := time.ParseDuration(signed.HealthTimeout)
	if s.Kind != "" {
		if signed.HealthPath != "" || err != nil || duration <= 0 || duration > time.Minute {
			fail(w, 400, "invalid_health", "a background service or a helper has no health path, and a timeout of at most 60s")
			return false
		}
		return checkIntentVolume(w, s.Kind, signed.Volume)
	}
	if err != nil || !validHealth(signed.HealthPath, duration) {
		fail(w, 400, "invalid_health", "expected a local health path and timeout of at most 60s")
		return false
	}
	return checkIntentVolume(w, s.Kind, signed.Volume)
}

// checkIntentVolume checks the volume an intent names, and answers the
// request if it may not be used.
func checkIntentVolume(w http.ResponseWriter, kind, volume string) bool {
	err := CheckVolume(kind, volume)
	if err != nil {
		fail(w, 400, "volume", err.Error())
		return false
	}
	return true
}

// verifyIntent returns the intent, and the key that signed it, if that is one
// of the host's keys.
func (s *Server) verifyIntent(request intent.Signed) (verifiedIntent, error) {
	err := errors.New("this host has no deploy public key")
	for _, key := range s.signers(keys.ScopeDeploy, s.appName()) {
		var signed intent.Intent
		signed, err = request.Verify(key)
		if err == nil {
			signer := keys.Ed25519Key(key)
			return verifiedIntent{signed, Signer{Key: signer.Fingerprint(), Label: s.keyring().Label(signer)}}, nil
		}
	}
	return verifiedIntent{}, err
}

// newNonce returns a one-time value for the next deploy intent.
func newNonce() string {
	var value [16]byte
	// rand.Read never fails.
	rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

// useNonce reports whether nonce is the value this host last gave out, and
// retires it. The caller holds mu.
func (s *Server) useNonce(nonce string) bool {
	if s.nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(s.nonce)) != 1 {
		return false
	}
	s.nonce = ""
	return true
}

// candidateConfigHash identifies the config a release activated now would
// start with. The caller holds mu.
func (s *Server) candidateConfigHash() (string, error) {
	var data []byte
	path := ConfigPath(s.Root, true)
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return "", err
		}
	}
	return intent.ConfigHash(data), nil
}

func validHealth(path string, timeout time.Duration) bool {
	return timeout > 0 && timeout <= time.Minute && strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//")
}

// beginActivation starts the activation a verified intent asks for. An
// intent is accepted once, and only for the config now waiting on the host.
func (s *Server) beginActivation(w http.ResponseWriter, signed verifiedIntent) {
	id, healthPath := signed.Release, signed.HealthPath
	// checkActivation has checked the timeout.
	timeout, _ := time.ParseDuration(signed.HealthTimeout)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.result.State == "activating" {
		if s.result.SHA256 == id {
			w.WriteHeader(http.StatusAccepted)
		} else {
			fail(w, 409, "activation_busy", "another release is being activated")
		}
		return
	}
	if s.restarting {
		failRestarting(w)
		return
	}
	if !s.useNonce(signed.Nonce) {
		fail(w, 403, "intent", "deploy intent was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	config, err := s.candidateConfigHash()
	if err != nil {
		fail(w, 500, "storage", "could not read config")
		return
	}
	if signed.Config != config {
		fail(w, 403, "intent", "deploy intent does not match the config on this host; send the config and sign again")
		return
	}
	// A deploy can replace an unreadable selection when nothing is running.
	_, previous, err := s.selection()
	if err != nil && s.running != "" {
		fail(w, 500, "selection", "could not read release selection")
		return
	}
	if err := s.checkRelease(id); err != nil {
		fail(w, 404, "release_missing", err.Error())
		return
	}
	volume, err := VolumeName(s.Root, false)
	if err != nil {
		fail(w, 500, "storage", "could not read the volume")
		return
	}
	// A staged config, or another volume, restarts the running release to
	// apply it.
	if s.running == id && !s.configPending() && signed.Volume == volume {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	err = s.stageVolume(signed.Volume)
	if err != nil {
		fail(w, 500, "storage", "could not store the volume")
		return
	}
	// An unusable release cannot be a rollback target.
	if s.checkRelease(previous) != nil {
		previous = ""
	}
	keep := retainedReleases(id, s.running, previous)
	started := time.Now().UTC()
	result := activation{SHA256: id, State: "activating", HealthPath: healthPath, StartedAt: &started}
	s.result = result
	go func() {
		durable := false
		err := s.Activate(id, healthPath, timeout, signed.signer, func() error {
			var saveErr error
			durable, saveErr = s.saveSelection(keep)
			if saveErr != nil {
				return saveErr
			}
			saveErr = s.keepStagedConfig()
			if saveErr != nil {
				return saveErr
			}
			return s.keepStagedVolume()
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		finished := time.Now().UTC()
		result.FinishedAt = &finished
		if err != nil {
			result.State, result.Error = "rolled_back", err.Error()
			s.result = result
			dropErr := s.dropStagedVolume()
			if dropErr != nil {
				log.Printf("GoHost deploy: drop the staged volume: %v", dropErr)
			}
			return
		}
		s.running, s.startupError = id, ""
		s.health.path, s.health.timeout = healthPath, timeout
		result.State = "active"
		if durable {
			if err := s.pruneReleases(keep); err != nil {
				log.Printf("GoHost deploy: prune releases: %v", err)
				result.Error = "activation succeeded, but some old releases could not be removed"
			}
		} else {
			result.Error = "activation succeeded, but releases were kept because the selection could not be synced"
		}
		s.result = result
	}()
	w.WriteHeader(http.StatusAccepted)
}

// ErrBusy means another activation is in progress.
var ErrBusy = errors.New("another release is being activated")

// Revert switches back to the previous release because the running release,
// failed, keeps crashing. It repeats the health check that release passed
// and returns once the switch has started. The failed release stays on disk
// until the next successful activation, but is no longer a rollback target.
//
// No intent signs this switch, so it never applies a staged config, which a
// client may send without one. The previous release starts with the
// stored config, and a staged one is deleted.
func (s *Server) Revert(failed, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.result.State == "activating" {
		return ErrBusy
	}
	if s.running != failed {
		return fmt.Errorf("release %s is no longer running", failed)
	}
	_, previous, err := s.selection()
	if err == nil && (previous == "" || previous == failed) {
		err = errors.New("there is no previous release")
	}
	if err == nil {
		err = s.checkRelease(previous)
	}
	if err == nil {
		err = s.dropStagedConfig()
	}
	if err == nil {
		err = s.dropStagedVolume()
	}
	if err != nil {
		s.result = activation{SHA256: failed, State: "active", HealthPath: s.health.path,
			Error: fmt.Sprintf("release %s; could not switch back: %v", reason, err)}
		return err
	}
	healthPath, timeout := s.health.path, s.health.timeout
	started := time.Now().UTC()
	result := activation{SHA256: previous, State: "activating", HealthPath: healthPath, StartedAt: &started}
	s.result = result
	go func() {
		err := s.Activate(previous, healthPath, timeout, Signer{}, func() error {
			_, saveErr := s.saveSelection([2]string{previous})
			return saveErr
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		finished := time.Now().UTC()
		result.SHA256, result.FinishedAt = failed, &finished
		if err != nil {
			result.State = "active"
			result.Error = fmt.Sprintf("release %s; switching back to %s failed: %v", reason, previous, err)
		} else {
			s.running = previous
			result.State = "rolled_back"
			result.Error = fmt.Sprintf("release %s; switched back to %s", reason, previous)
		}
		s.result = result
		log.Printf("GoHost deploy: %s", result.Error)
	}()
	return nil
}

// retainedReleases keeps the release being activated and the most recent
// other release from history, which becomes the rollback target.
func retainedReleases(active string, history ...string) [2]string {
	keep := [2]string{active}
	for _, id := range history {
		if id != "" && id != active {
			keep[1] = id
			break
		}
	}
	return keep
}

func (s *Server) pruneReleases(keep [2]string) error {
	root := filepath.Join(s.Root, "releases")
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		id := entry.Name()
		// The ID check leaves upload staging alone.
		if !entry.IsDir() || id == keep[0] || id == keep[1] || !releaseID.MatchString(id) {
			continue
		}
		failures = append(failures, os.RemoveAll(filepath.Join(root, id)))
	}
	return errors.Join(append(failures, syncDir(root))...)
}

func (s *Server) saveSelection(keep [2]string) (bool, error) {
	f, err := os.CreateTemp(s.Root, ".selection-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprintf(f, "%s\n%s\n", keep[0], keep[1])
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(s.Root, "selection"))
	}
	if err != nil {
		return false, err
	}
	// The selection has already changed after rename. Keep the live choice
	// consistent with it even if the final directory sync reports an error.
	if err := syncDir(s.Root); err != nil {
		log.Printf("GoHost deploy: sync release selection: %v", err)
		return false, nil
	}
	return true, nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
