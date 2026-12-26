package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// hasHelper reports whether the node has a selected release of the helper
// called name.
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

// missingHelper returns the first of helpers, which an app's release lists,
// that the node has no release of, or "" when it has them all.
func (s *Server) missingHelper(helpers []string) string {
	for _, name := range helpers {
		if s.Services == nil || !s.Services.hasHelper(name) {
			return name
		}
	}
	return ""
}

// ListsHelper reports whether the app's running release lists the helper
// called name in its manifest, which was checked when the release started.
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

// NewHelper returns the Service of the helper called name, whose store is at
// root. Starting or activating a release only checks it against trust and
// selects it. changed is called once an activation has selected another
// release, so that an app which lists the helper can be started again on it.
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
