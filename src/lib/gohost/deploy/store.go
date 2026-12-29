package deploy

import (
	"errors"
	"io/fs"
	"log"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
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

// Store manages releases for one app, service or helper.
type Store struct {
	Root string
	// App is empty before enrolment or names the service in a service store.
	// Read through appName or under mu.
	App string
	// Kind is empty for the HTTP app, KindService or KindHelper otherwise.
	Kind string
	// Only the app store has Services. Without it, service routes and helper
	// dependencies are unavailable.
	Services *Services
	// Keyring is required and holds the node's trusted keys and their scopes.
	Keyring  *keys.Keyring
	Activate Activator
	Restarts func() uint64
	Logs     *logbuffer.Buffer
	// VolumeSpace reports mounted capacity and free bytes.
	VolumeSpace func(name string) (size, free int64, ok bool)

	usage *usageCache
	mu    sync.Mutex
	// running is empty when no release has started.
	running string
	// startupError explains an empty running. A successful activation clears it.
	startupError string
	result       activation
	// Block new starts once a restart is pending.
	restarting bool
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
	if s.App == "" {
		err = settings.ErrNone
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
