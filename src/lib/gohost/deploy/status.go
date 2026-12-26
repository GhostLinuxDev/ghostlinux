package deploy

import (
	"net/http"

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
	ReleaseIDs    string             `json:"release_ids"`
	MaxReleaseMB  int64              `json:"max_release_mb"`
	KeyLists      map[string]uint64  `json:"key_lists,omitempty"`
	Trust         nodeTrust          `json:"trust"`
	StartupError  string             `json:"startup_error,omitempty"`
	ConfigPending bool               `json:"config_pending,omitempty"`
	Restarts      *uint64            `json:"restarts,omitempty"`
	Logs          *[]string          `json:"logs,omitempty"`
	GoHost        string             `json:"gohost,omitempty"`
	Initramfs     string             `json:"initramfs,omitempty"`
	Kernel        string             `json:"kernel,omitempty"`
	KernelRelease string             `json:"kernel_release,omitempty"`
	Boot          *BootTimes         `json:"boot,omitempty"`
	UptimeMS      *int64             `json:"uptime_ms,omitempty"`
	Updates       any                `json:"updates,omitempty"`
	Handshakes    any                `json:"failed_handshakes,omitempty"`
	Connections   any                `json:"connections,omitempty"`
	Services      *map[string]string `json:"services,omitempty"`
	Helpers       map[string]string  `json:"helpers,omitempty"`
	Disk          *disk              `json:"disk,omitempty"`
	Volume        *volumeReport      `json:"volume,omitempty"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	// With nothing running, an unreadable selection is part of what to report.
	current, previous, err := s.selection()
	if err != nil && s.running != "" {
		s.mu.Unlock()
		fail(w, 500, "selection", "could not read release selection")
		return
	}
	if s.nonce == "" {
		if s.Challenge != nil {
			s.nonce = s.Challenge()
		} else {
			s.nonce = newNonce()
		}
	}
	result := statusResponse{
		App: s.App, Kind: s.Kind, Current: s.running, Previous: previous, Selected: current,
		Activation: s.result, Nonce: s.nonce, StartupError: s.startupError, ConfigPending: s.configPending(),
		ReleaseIDs: apprelease.IDs, MaxReleaseMB: MaxReleaseMB, Volume: s.volume(),
		GoHost: s.GoHost, Initramfs: s.Initramfs, Kernel: s.Kernel, KernelRelease: s.KernelRelease, Boot: s.Boot,
	}
	s.mu.Unlock()

	// Disk scans, other stores and a slow reader must not block activation.
	result.KeyLists, result.Trust = s.keyring().Versions(), s.trust()
	if s.Restarts != nil {
		n := s.Restarts()
		result.Restarts = &n
	}
	if s.Logs != nil {
		lines := s.Logs()
		result.Logs = &lines
	}
	if s.Updates != nil {
		result.Updates = s.Updates()
	}
	if s.Uptime != nil {
		ms := s.Uptime().Milliseconds()
		result.UptimeMS = &ms
	}
	if s.Handshakes != nil {
		result.Handshakes = s.Handshakes()
	}
	if s.Connections != nil {
		result.Connections = s.Connections()
	}
	if s.Services != nil {
		services, helpers := s.Services.current()
		result.Services, result.Helpers = &services, helpers
	}
	space, err := diskSpace(s.Root)
	if err == nil {
		if s.Kind == "" {
			space.Used = s.usage.read(s.Root)
		}
		result.Disk = &space
	}
	writeJSON(w, 200, result)
}
