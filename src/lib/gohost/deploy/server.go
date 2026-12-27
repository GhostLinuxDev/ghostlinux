package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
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

type Server struct {
	// Install sends init the boot pair. Scheduled updates use the staged
	// channel manifest for authorization.
	Install func(kernel, initramfs, manifest []byte, proof intent.Signed) error
	// Challenge, AddRoots and Rotate keep the durable trust state in init.
	Challenge func() string
	AddRoots  func([]byte, []byte) error
	Rotate    func(keys.Envelope) error

	Root string
	// App is empty before enrolment or names the service in a service store.
	// Read through appName or under mu.
	App string
	// Kind is empty for the HTTP app, KindService or KindHelper otherwise.
	Kind string
	// Only the app store has Services. Without it, service routes and helper
	// dependencies are unavailable.
	Services *Services
	// Configure applies a node's first settings, which arrive after boot.
	Configure func(settings.Node) error
	// Keyring is required and holds the node's trusted keys and their scopes.
	Keyring *keys.Keyring
	// Claim restricts rootless nodes to the claim API, open to any client.
	Claim    *Claim
	Activate Activator
	Restarts func() uint64
	Logs     func() []string
	// A missing Identity disables the identity API.
	Identity Identity
	// BootError says why the selected release did not start at boot.
	BootError error
	// Status includes SHA-256 hashes of GoHost and both boot files.
	GoHost, Initramfs, Kernel string
	// KernelRelease is the release the running kernel gives, such as 7.3.7.
	KernelRelease string
	// Restart enables restart and system replacement routes.
	Restart func()
	// Release verifies the manifest and boot files and records a trial.
	// Without it, upgrades are disabled.
	Release func(manifest, kernel, initramfs []byte) (string, error)
	// Updates reports what the update client knows, for status.
	Updates func() any
	// Boot and Uptime let ghost measure restart downtime.
	Boot   *BootTimes
	Uptime func() time.Duration
	// Relaxed lifts per-key request limits on the node store.
	Relaxed func() bool
	// VolumeSpace reports mounted capacity and free bytes.
	VolumeSpace func(name string) (size, free int64, ok bool)

	usage usageCache
	owner *Services // service stores invalidate the node's disk report

	mu sync.Mutex
	// running is empty when no release has started.
	running string
	// startupError explains an empty running. A successful activation clears it.
	startupError string
	result       activation
	// Block new starts once a restart is pending.
	restarting bool
	// Status issues the nonce. The next accepted intent consumes it.
	nonce string
	// health is the check the running release passed. Revert reuses it.
	health Health
}

func (s *Server) signedBy(data, signature []byte) bool {
	return signedBy(s.Keyring.Keys(keys.ScopeDeploy, s.appName()), data, signature)
}

// TLS proves key possession. Check scope here, including the app for deploys.
func (s *Server) requireClient(r *http.Request, scope string) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return errors.New("the client presented no deploy key")
	}
	presented, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("the client did not present an Ed25519 key")
	}
	app := ""
	if scope == keys.ScopeDeploy {
		app = s.appName()
	}
	return s.Keyring.Allows(keys.Ed25519Key(presented), scope, app)
}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KindService denotes a background process without a port or health path.
const KindService = apprelease.KindService

// KindHelper denotes a stored executable that only a requesting app runs at
// /helpers/<name> under its own UID.
const KindHelper = apprelease.KindHelper

// Serialize uploads, removals and system changes node-wide. Lock in order of
// uploading, Services.mu, then Server.mu. Never look up another store while
// holding Server.mu.
var uploading sync.Mutex

// Handler initializes the store once before serving. Keep the API available for
// recovery even if startup failed.
func (s *Server) Handler() http.Handler {
	if s.Keyring == nil || (s.Services != nil && s.Services.Keyring == nil) {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fail(w, http.StatusServiceUnavailable, "keyring", "missing deploy keyring")
		})
	}
	s.prepare(Selected(s.Root))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.limited(limitStatus, s.status))
	mux.HandleFunc("GET /v1/releases", s.limited(limitRead, s.list))
	mux.HandleFunc("PUT /v1/releases/{sha256}", s.limited(limitDeploy, s.upload))
	mux.HandleFunc("POST /v1/releases/{sha256}/activate", s.limited(limitDeploy, s.activate))
	mux.HandleFunc("POST /v1/rollback", s.limited(limitDeploy, s.activate))
	mux.HandleFunc("PUT /v1/config", s.limited(limitDeploy, s.putConfig))
	mux.HandleFunc("PUT /v1/keys", s.limited(limitTrust, s.putKeyList))
	mux.HandleFunc("GET /v1/claim", s.limited(limitClaim, s.claimOffer))
	mux.HandleFunc("POST /v1/claim", s.limited(limitClaim, s.takeClaim))
	mux.HandleFunc("GET /v1/identity", s.limited(limitRead, s.identity))
	mux.HandleFunc("PUT /v1/identity", s.limited(limitTrust, s.putIdentity))
	mux.HandleFunc("POST /v1/identity/rekey", s.limited(limitTrust, s.rekey))
	if s.Restart != nil {
		if s.Release != nil {
			mux.HandleFunc("PUT /v1/system/release", s.limited(limitTrust, s.upgradeRelease))
		}
		mux.HandleFunc("POST /v1/system/restart", s.limited(limitTrust, s.restart))
	}
	if s.Services != nil {
		s.Services.node = s
		s.Services.routes(mux)
	}
	return s.claimGate(mux)
}

// prepare reads the store's state before it serves requests.
func (s *Server) prepare(current string, err error) {
	// Leftover staging only costs space, so it must not stop the API.
	if cleanupErr := s.removeAbandonedUploads(); cleanupErr != nil && !errors.Is(cleanupErr, fs.ErrNotExist) {
		log.Printf("GoHost deploy: remove abandoned uploads: %v", cleanupErr)
	}
	if s.BootError != nil {
		err = s.BootError
	}
	if s.App == "" {
		err = settings.ErrNone
	}
	if err != nil {
		s.startupError = err.Error()
		s.result = activation{SHA256: current, State: "unavailable", Error: s.startupError}
	} else {
		s.running = current
		if s.Kind == "" {
			s.health = HealthFor(s.Root, current)
		}
		s.result = activation{SHA256: current, State: "active"}
	}
}

// appName returns the app the node runs, or "" before it has settings.
func (s *Server) appName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.App
}

// failNotSetUp answers a request that needs the node's settings.
func failNotSetUp(w http.ResponseWriter) {
	fail(w, 409, "not_set_up", settings.ErrNone.Error())
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "error": message})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	entries, err := os.ReadDir(filepath.Join(s.Root, "releases"))
	// A service that has never been deployed has no store yet.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.mu.Unlock()
		fail(w, 500, "storage", "could not list releases")
		return
	}
	type release struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256,omitempty"`
	}
	releases := []release{}
	for _, entry := range entries {
		if entry.IsDir() && s.checkReleaseLayout(entry.Name()) == nil {
			item := release{ID: entry.Name()}
			if digest.MatchString(item.ID) {
				item.SHA256 = item.ID
			}
			releases = append(releases, item)
		}
	}
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"releases": releases})
}
