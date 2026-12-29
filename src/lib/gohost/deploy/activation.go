package deploy

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// Signer identifies the requesting key. Automatic switches use the zero value.
type Signer struct {
	// Key is the key's fingerprint.
	Key string
	// Label is what the node's key list calls it, if anything.
	Label string
}

// An Activator calls persist after the candidate passes its health check.
type Activator func(id, healthPath string, timeout time.Duration, signer Signer, persist func() error) error

type activation struct {
	SHA256     string     `json:"sha256"`
	State      string     `json:"state"`
	Error      string     `json:"error,omitempty"`
	HealthPath string     `json:"health_path,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

func (node *Server) activate(s *Store, w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sha256")
	if !digest.MatchString(id) {
		fail(w, 400, "invalid_release", "invalid release ID")
		return
	}
	signed, ok := s.readIntent(w, r)
	if !ok {
		return
	}
	timeout := s.checkActivation(w, signed.Intent)
	if timeout == 0 {
		return
	}
	if signed.Release != id {
		fail(w, 403, "intent", "deploy intent names another release")
		return
	}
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
	if s == &node.Store && node.restarting {
		fail(w, 409, "restarting", restartingMessage)
		return
	}
	s.beginActivation(w, signed, timeout)
}

// Caller holds mu. Hash the config a new activation would use.
func (s *Store) candidateConfigHash() (string, error) {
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

// Caller holds the store lock. Consume the intent only for the pending config.
func (s *Store) beginActivation(w http.ResponseWriter, signed verifiedIntent, timeout time.Duration) {
	id, healthPath := signed.Release, signed.HealthPath
	if !s.useNonce(signed.Nonce) {
		fail(w, 403, "intent", errNonce.Error())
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
	if err := s.checkReleaseLayout(id); err != nil {
		fail(w, 404, "release_missing", err.Error())
		return
	}
	volume, err := VolumeName(s.Root, false)
	if err != nil {
		fail(w, 500, "storage", "could not read the volume")
		return
	}
	// Config or volume changes require restarting even the same release.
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
	if s.checkReleaseLayout(previous) != nil {
		previous = ""
	}
	keep := retainedReleases(id, s.running, previous)
	s.startActivation(id, healthPath)
	s.record(id, "activation started")
	go func() {
		durable := false
		err := s.Activate(id, healthPath, timeout, signed.signer, func() error {
			var saveErr error
			if healthPath != "" {
				if err := saveHealth(s.Root, id, Health{Path: healthPath, Timeout: timeout}); err != nil {
					return err
				}
			}
			durable, saveErr = s.saveSelection(keep)
			if saveErr != nil {
				return saveErr
			}
			if s.configPending() {
				if err := s.keepStaged(stagedConfigFile, configFile); err != nil {
					return err
				}
			}
			return s.keepStaged(stagedVolumeFile, volumeFile)
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		finished := time.Now().UTC()
		s.result.FinishedAt = &finished
		if err != nil {
			s.record(id, "activation failed: "+err.Error())
			s.result.State, s.result.Error = "rolled_back", err.Error()
			dropErr := s.dropStaged(stagedVolumeFile)
			if dropErr != nil {
				log.Printf("GoHost deploy: drop the staged volume: %v", dropErr)
			}
			return
		}
		s.running, s.startupError = id, ""
		s.result.State = "active"
		s.record(id, "activation succeeded")
		if durable {
			if err := s.pruneReleases(keep); err != nil {
				log.Printf("GoHost deploy: prune releases: %v", err)
				s.result.Error = "activation succeeded, but some old releases could not be removed"
			}
		} else {
			s.result.Error = "activation succeeded, but releases were kept because the selection could not be synced"
		}
	}()
	w.WriteHeader(http.StatusAccepted)
}

// Caller holds mu. Publish the pending state before starting the activation.
func (s *Store) startActivation(id, path string) {
	now := time.Now().UTC()
	s.result = activation{SHA256: id, State: "activating", HealthPath: path, StartedAt: &now}
}

// ErrBusy means another activation is in progress.
var ErrBusy = errors.New("another release is being activated")

// Revert rechecks the previous release and returns once rollback starts. The
// failed release stays on disk but loses rollback eligibility. Without a signed
// intent, discard staged config and use the stored one.
func (s *Store) Revert(failed, reason string) error {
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
		err = s.checkReleaseLayout(previous)
	}
	if err == nil {
		err = s.dropStaged(stagedConfigFile)
	}
	if err == nil {
		err = s.dropStaged(stagedVolumeFile)
	}
	if err != nil {
		s.result = activation{SHA256: failed, State: "active", HealthPath: HealthFor(s.Root, failed).Path,
			Error: fmt.Sprintf("release %s; could not switch back: %v", reason, err)}
		return err
	}
	health := HealthFor(s.Root, previous)
	s.startActivation(previous, health.Path)
	go func() {
		err := s.Activate(previous, health.Path, health.Timeout, Signer{}, func() error {
			_, saveErr := s.saveSelection([2]string{previous})
			return saveErr
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		finished := time.Now().UTC()
		s.result.SHA256, s.result.FinishedAt = failed, &finished
		if err != nil {
			s.result.State = "active"
			s.result.Error = fmt.Sprintf("release %s; switching back to %s failed: %v", reason, previous, err)
		} else {
			s.running = previous
			s.result.State = "rolled_back"
			s.result.Error = fmt.Sprintf("release %s; switched back to %s", reason, previous)
		}
		log.Printf("GoHost deploy: %s", s.result.Error)
	}()
	return nil
}
