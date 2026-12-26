package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func (s *Services) hasHelper(name string) bool {
	s.mu.Lock()
	store := s.stores[name]
	if store == nil || store.removing || store.server.Kind != KindHelper {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	store.server.mu.Lock()
	defer store.server.mu.Unlock()
	return store.server.running != ""
}

// Return the first unavailable helper or "".
func (s *Server) missingHelper(helpers []string) string {
	for _, name := range helpers {
		if s.Services == nil || !s.Services.hasHelper(name) {
			return name
		}
	}
	return ""
}

// ListsHelper checks the running release's verified manifest.
func (s *Server) ListsHelper(name string) bool {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running == "" {
		return false
	}
	data, err := os.ReadFile(filepath.Join(s.Root, "releases", running, "manifest.json"))
	if err != nil {
		return false
	}
	var manifest struct {
		Helpers []string `json:"helpers"`
	}
	err = json.Unmarshal(data, &manifest)
	if err != nil {
		return false
	}
	return slices.Contains(manifest.Helpers, name)
}

// helper is the Service of a helper, which is stored and never run.
type helper struct {
	root    string
	trust   Trust
	changed func()
}

// NewHelper verifies and selects releases without running them. After a selection
// change, changed can restart dependent apps.
func NewHelper(root string, trust Trust, changed func()) Service {
	return &helper{root: root, trust: trust, changed: changed}
}

func (h *helper) Start(id string) error {
	return h.trust.Verify(h.root, id)
}

func (h *helper) Activate(id string, _ time.Duration, persist func() error) error {
	err := h.trust.Verify(h.root, id)
	if err != nil {
		return fmt.Errorf("verify release %s: %w", id, err)
	}
	err = persist()
	if err != nil {
		return err
	}
	if h.changed != nil {
		h.changed()
	}
	return nil
}

func (h *helper) Stop()            {}
func (h *helper) Restarts() uint64 { return 0 }
func (h *helper) Logs() []string   { return nil }
