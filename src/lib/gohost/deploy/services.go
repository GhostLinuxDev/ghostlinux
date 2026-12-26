package deploy

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Service runs one background service's releases. GoHost implements it.
type Service interface {
	// Start verifies and supervises id without waiting for it to settle.
	Start(id string) error
	// Activate restores the previous release unless id survives settle and
	// persist succeeds.
	Activate(id string, settle time.Duration, persist func() error) error
	// Stop stops the service and waits for it to exit.
	Stop()
	// Restarts counts restarts of the running release since it started.
	Restarts() uint64
	// Logs returns the service's last lines of output.
	Logs() []string
}

// Services manages stores under /v1/services/{name} for background services and
// helpers. Empty stores use ?kind= and default to KindService. Existing releases
// fix the kind.
type Services struct {
	// Root holds one store per service.
	Root string
	// Keyring is the node's keyring, shared by every store.
	Keyring *keys.Keyring
	// New returns an idle service or helper.
	New func(name, kind string) Service
	// VolumeSpace is each background service's store's, for status.
	VolumeSpace func(name string) (size, free int64, ok bool)

	// node is the app's store, whose settings say whether the node is set up.
	node *Server
	// mu guards stores and added. Take it before a store's own lock.
	mu     sync.Mutex
	stores map[string]*serviceStore
	// added counts the stores made, to order them.
	added uint64
}

// Boot starts selected services and verifies helpers without running them. Status
// retains failures until successful deployment or rollback.
func (s *Services) Boot() {
	entries, err := os.ReadDir(s.Root)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("GoHost services: %v", err)
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !apprelease.ValidName(name) {
			continue
		}
		root := filepath.Join(s.Root, name)
		id, bootErr := Selected(root)
		kind := storedKind(root, id)
		run := s.New(name, kind)
		if bootErr == nil {
			if kind == KindHelper {
				// A helper never starts: Start only checks its release.
				log.Printf("GoHost services: checking helper %s release %s", name, id)
			} else {
				log.Printf("GoHost services: starting %s %s release %s", kind, name, id)
			}
			bootErr = run.Start(id)
		}
		if bootErr != nil && !errors.Is(bootErr, ErrNoRelease) {
			log.Printf("GoHost services: %s %s unavailable: %v", kind, name, bootErr)
		}
		s.add(name, kind, run, id, bootErr)
	}
}

// Shutdown stops every service.
func (s *Services) Shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, store := range s.stores {
		store.run.Stop()
	}
}
