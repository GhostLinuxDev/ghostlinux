package deploy

import (
	"errors"
	"io/fs"
	"log"
	"sync"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Store manages releases for one app, service or helper.
type Store struct {
	Root string
	// App names this workload. Before enrolment the app store has no name.
	App string
	// Kind is empty for the HTTP app, KindService or KindHelper otherwise.
	Kind string
	// Keyring is required and holds the node's trusted keys and their scopes.
	Keyring  *keys.Keyring
	Activate Activator
	Restarts func() uint64
	Logs     *logbuffer.Buffer
	usage    *usageCache // Shared across stores for disk usage invalidation.

	mu sync.Mutex // Guards App and the fields below.
	// running is empty when no release has started.
	running string
	// startupError explains an empty running. A successful activation clears it.
	startupError string
	result       activation
	// Status issues the nonce. The next accepted intent consumes it.
	nonce string
}

func (s *Store) signedBy(data, signature []byte) bool {
	return signedBy(s.Keyring.Keys(keys.ScopeDeploy, s.appName()), data, signature)
}

// prepare reads the store's state before it serves requests.
func (s *Store) prepare(current string, err error) {
	// Leftover staging only costs space, so it must not stop the API.
	if cleanupErr := s.removeAbandonedUploads(); cleanupErr != nil && !errors.Is(cleanupErr, fs.ErrNotExist) {
		log.Printf("GoHost deploy: remove abandoned uploads: %v", cleanupErr)
	}
	if err != nil {
		s.startupError = err.Error()
		s.result = activation{SHA256: current, State: "unavailable", Error: s.startupError}
	} else {
		s.running = current
		s.result = activation{SHA256: current, State: "active"}
	}
}

// appName returns the app the node runs, or "" before it has settings.
func (s *Store) appName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.App
}
