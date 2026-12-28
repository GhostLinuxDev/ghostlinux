package deploy

import "time"

// Return the first unavailable helper or "".
func (s *Server) missingHelper(helpers []string) string {
	if len(helpers) == 0 {
		return ""
	}
	if s.Services == nil {
		return helpers[0]
	}
	s.Services.mu.Lock()
	defer s.Services.mu.Unlock()
	for _, name := range helpers {
		store := s.Services.stores[name]
		if store == nil || store.server.Kind != KindHelper || store.current() == "" {
			return name
		}
	}
	return ""
}

// A helper shares the service lifecycle but the app launches it on demand.
type helper struct {
	root     string
	trust    Trust
	activate func(string, string, func() error) error
}

// The dependent app must pass its health check before selecting a new helper.
func NewHelper(root string, trust Trust, activate func(string, string, func() error) error) Service {
	return &helper{root: root, trust: trust, activate: activate}
}

func (h *helper) Start(id string) error {
	return h.trust.Verify(h.root, id)
}

func (h *helper) Activate(id string, _ time.Duration, persist func() error) error {
	if err := h.Start(id); err != nil {
		return err
	}
	if h.activate == nil {
		return persist()
	}
	return h.activate(h.trust.App, id, persist)
}

func (h *helper) Stop()            {}
func (h *helper) Restarts() uint64 { return 0 }
