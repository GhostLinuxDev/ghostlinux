package deploy

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

// Pointers distinguish a reported zero or empty list from a field the store omits.
type statusResponse struct {
	App           string             `json:"app"`
	Kind          string             `json:"kind,omitempty"`
	Current       string             `json:"current"`
	Previous      string             `json:"previous"`
	Selected      string             `json:"selected"`
	Activation    activation         `json:"activation"`
	Nonce         string             `json:"nonce"`
	Releases      []string           `json:"releases"`
	ReleaseIDs    string             `json:"release_ids"`
	MaxReleaseMB  int64              `json:"max_release_mb"`
	KeyLists      map[string]uint64  `json:"key_lists,omitempty"`
	Trust         nodeTrust          `json:"trust"`
	StartupError  string             `json:"startup_error,omitempty"`
	Restarts      *uint64            `json:"restarts,omitempty"`
	Logs          *[]string          `json:"logs,omitempty"`
	GoHost        string             `json:"gohost,omitempty"`
	Initramfs     string             `json:"initramfs,omitempty"`
	Kernel        string             `json:"kernel,omitempty"`
	KernelRelease string             `json:"kernel_release,omitempty"`
	Boot          *BootTimes         `json:"boot,omitempty"`
	UptimeMS      *int64             `json:"uptime_ms,omitempty"`
	Updates       any                `json:"updates,omitempty"`
	Services      *map[string]string `json:"services,omitempty"`
	Helpers       map[string]string  `json:"helpers,omitempty"`
	Disk          *disk              `json:"disk,omitempty"`
	Volume        *volumeReport      `json:"volume,omitempty"`
}

func (node *Server) status(s *Store, w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	// With nothing running, an unreadable selection is part of what to report.
	current, previous, err := s.selection()
	if err != nil && s.running != "" {
		s.mu.Unlock()
		fail(w, 500, "selection", "could not read release selection")
		return
	}
	if s.nonce == "" {
		if s == &node.Store && node.Challenge != nil {
			s.nonce = node.Challenge()
		} else {
			s.nonce = newNonce()
		}
	}
	result := statusResponse{
		App: s.App, Kind: s.Kind, Current: s.running, Previous: previous, Selected: current,
		Activation: s.result, Nonce: s.nonce, StartupError: s.startupError,
		ReleaseIDs: apprelease.IDs, MaxReleaseMB: apprelease.MaxReleaseMB, Volume: s.volume(),
	}
	s.mu.Unlock()

	// Disk scans, other stores and a slow reader must not block activation.
	result.Releases = s.storedReleases()
	if v := result.Volume; v != nil && node.VolumeSpace != nil {
		size, free, ok := node.VolumeSpace(v.Name)
		if ok {
			v.Size, v.Free = size, free
		}
	}
	result.KeyLists, result.Trust.Lists = s.Keyring.Versions(), s.Keyring.Roots()
	if s.Restarts != nil {
		n := s.Restarts()
		result.Restarts = &n
	}
	if s.Logs != nil {
		lines := s.Logs.Lines()
		result.Logs = &lines
	}
	if space, err := diskSpace(s.Root); err == nil {
		result.Disk = &space
	}
	if s == &node.Store {
		node.addNodeStatus(&result)
	}
	writeJSON(w, 200, result)
}

func (s *Server) addNodeStatus(result *statusResponse) {
	result.GoHost, result.Initramfs, result.Kernel = s.GoHost, s.Initramfs, s.Kernel
	result.KernelRelease, result.Boot = s.KernelRelease, s.Boot
	s.addIdentity(&result.Trust)
	if result.Disk != nil {
		result.Disk.Used = s.disk.read(s.Root)
	}
	if s.Updates != nil {
		result.Updates = s.Updates()
	}
	if s.Uptime != nil {
		ms := s.Uptime().Milliseconds()
		result.UptimeMS = &ms
	}
	if s.Services != nil {
		services, helpers := s.Services.current()
		result.Services, result.Helpers = &services, helpers
	}
}

// ReadDir returns sorted names. A missing directory means no releases yet.
// A read error leaves status usable and lets the legacy list report the error.
func (s *Store) storedReleases() []string {
	entries, err := os.ReadDir(filepath.Join(s.Root, "releases"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && s.checkReleaseLayout(entry.Name()) == nil {
			ids = append(ids, entry.Name())
		}
	}
	return ids
}

// Older clients expect a separate list of objects with an optional digest.
func (s *Store) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	ids := s.storedReleases()
	s.mu.Unlock()
	if ids == nil {
		fail(w, 500, "storage", "could not list releases")
		return
	}
	type release struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256,omitempty"`
	}
	releases := make([]release, len(ids))
	for i, id := range ids {
		releases[i].ID = id
		if digest.MatchString(id) {
			releases[i].SHA256 = id
		}
	}
	writeJSON(w, 200, map[string]any{"releases": releases})
}
