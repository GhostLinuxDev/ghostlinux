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

func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sha256")
	// Rollback takes its ID from the signed intent alone.
	if id != "" && !digest.MatchString(id) {
		fail(w, 400, "invalid_release", "expected a SHA-256 release ID")
		return
	}
	signed, ok := s.readIntent(w, r)
	if !ok || !s.checkActivation(w, signed.Intent) {
		return
	}
	if id != "" && signed.Release != id {
		fail(w, 403, "intent", "deploy intent names another release")
		return
	}
	s.beginActivation(w, signed)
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
	if err := s.checkReleaseLayout(id); err != nil {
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
	if s.checkReleaseLayout(previous) != nil {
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
			if s.configPending() {
				saveErr = s.keepStaged(stagedConfigFile, configFile)
				if saveErr != nil {
					return saveErr
				}
			}
			return s.keepStaged(stagedVolumeFile, volumeFile)
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		finished := time.Now().UTC()
		result.FinishedAt = &finished
		if err != nil {
			result.State, result.Error = "rolled_back", err.Error()
			s.result = result
			dropErr := s.dropStaged(stagedVolumeFile)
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
		err = s.checkReleaseLayout(previous)
	}
	if err == nil {
		err = s.dropStaged(stagedConfigFile)
	}
	if err == nil {
		err = s.dropStaged(stagedVolumeFile)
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
