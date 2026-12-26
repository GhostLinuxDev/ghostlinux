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
	// Start checks release id and runs it, restarting it when it exits. It
	// does not wait for the release to settle.
	Start(id string) error
	// Activate replaces the running release, if any, with id. It returns nil
	// once id has stayed up for settle and persist has succeeded. Otherwise it
	// has started the old release again.
	Activate(id string, settle time.Duration, persist func() error) error
	// Stop stops the service and waits for it to exit.
	Stop()
	// Restarts counts restarts of the running release since it started.
	Restarts() uint64
	// Logs returns the service's last lines of output.
	Logs() []string
}

// Services are a node's background services. Each has a release store of its
// own, named after it, with the same layout as the app's, and is deployed,
// rolled back and removed through its own routes under /v1/services/{name}.
// A service has no config, no port and no health path.
//
// A node's helpers are kept among them, each in a store of kind KindHelper.
// A store's kind is that of the releases it holds. An empty store takes the
// kind a client asks for, with ?kind= on its request, and is a service's
// when the client names none.
type Services struct {
	// Root holds one store per service.
	Root string
	// Keyring is the node's keyring, shared by every store.
	Keyring *keys.Keyring
	// New returns the service called name, of kind KindService or
	// KindHelper, running nothing yet.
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

// Boot starts the selected release of every service on the disk. A service
// whose release cannot start reports why in its status until a deploy or a
// rollback succeeds. Starting a helper only checks its release.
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
