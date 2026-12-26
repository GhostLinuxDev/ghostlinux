package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// A Signer is the key that signed a deploy or rollback, as its events name it.
// It is zero when the node switches release by itself.
type Signer struct {
	// Key is the key's fingerprint.
	Key string
	// Label is what the node's key list calls it, if anything.
	Label string
}

// An Activator starts a release that signer asked for, and calls persist
// once it passes its health check.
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
	// Install gives init the boot pair and its authorization. For a scheduled
	// update the installer uses the staged channel manifest instead of a proof.
	Install func(kernel, initramfs, manifest []byte, proof intent.Signed) error
	// Challenge, AddRoots and Rotate keep the durable trust state in init.
	Challenge func() string
	AddRoots  func([]byte, []byte) error
	Rotate    func(keys.Envelope) error

	Root string
	// App is the name of the service the node runs. It is empty on a node
	// that has no settings yet, and set when ghost enrol sends them. Read it
	// through appName, or with mu held. For a background service's store it
	// is the service's name.
	App string
	// Kind is KindService for a background service's store, KindHelper for a
	// helper's, and empty for the node's HTTP app.
	Kind string
	// Services are the node's background services and its helpers, which
	// the app's releases may list and run. Only the app's store has them, and
	// without them the API has no service routes and takes no app release
	// that lists a helper.
	Services *Services
	// Configure applies a node's first settings, which arrive after boot.
	Configure func(settings.Node) error
	// Keys are the deploy public keys the image carries, used when there is
	// no Keyring. A signature by any of them is accepted, so an image can
	// carry the next key before the old one is dropped.
	Keys []ed25519.PublicKey
	// Keyring is what the node trusts: the image's keys until it is given a
	// root, then its key lists, each key within its scopes.
	Keyring *keys.Keyring
	// Claim is the code of a node that holds no roots. Until the node is
	// claimed with it, the API serves only claims, to any client.
	Claim        *Claim
	imageKeyring struct {
		once    sync.Once
		keyring *keys.Keyring
	}
	Activate Activator
	Restarts func() uint64
	Logs     func() []string
	// Identity is the node's own TLS identity. Without one, the identity API
	// answers 404.
	Identity Identity
	// BootError says why the selected release did not start at boot.
	BootError error
	// GoHost, Initramfs and Kernel say what the node is running: the SHA-256
	// of GoHost's own executable, of the initramfs it started from, which
	// BootedSystem returns, and of the kernel, which BootedKernel returns.
	// Status reports them.
	GoHost, Initramfs, Kernel string
	// KernelRelease is the release the running kernel gives, such as 7.3.7.
	KernelRelease string
	// Restart restarts the node, once a new boot file is in place or when a
	// signed statement asks. Without it the API has no route for replacing
	// the node's system or restarting it.
	Restart func()
	// Release checks a project release or local build that ghost upgrade
	// sends, its manifest and its files, and records that the node is about
	// to try it, returning its name, such as release 2026.12.4. Without it
	// the API has no route for replacing the node's system.
	Release func(manifest, kernel, initramfs []byte) (string, error)
	// Updates reports what the update client knows, for status.
	Updates func() any
	// Boot says how long this boot took, stage by stage, and Uptime how long
	// the kernel has run. Status reports them, so that ghost can tell how
	// long the node was away.
	Boot   *BootTimes
	Uptime func() time.Duration
	// Handshakes counts the TLS handshakes from clients that failed on each
	// of the node's ports since boot, which are not logged. Status reports
	// them.
	Handshakes func() any
	// Connections reports what the deploy API's port has refused and holds,
	// for status.
	Connections func() any
	// Relaxed reports whether the node's settings lift the limits on how
	// many requests a key may send, as the checks' do. Only the node's own
	// store has it.
	Relaxed func() bool
	// VolumeSpace returns the size and free space of the volume called name,
	// in bytes, if the node has mounted it. Status reports them.
	VolumeSpace func(name string) (size, free int64, ok bool)

	usage usageCache
	owner *Services // service stores invalidate the node's disk report

	mu sync.Mutex
	// running is empty when no release has started.
	running string
	// startupError explains an empty running. A successful activation clears it.
	startupError string
	result       activation
	// restarting is set once the node has a new boot file and is about to
	// restart. Nothing else starts after that.
	restarting bool
	// nonce is the one-time value the next deploy intent must carry. It is
	// empty until a status asks for one and after an intent has used it.
	nonce string
	// health is the check the running release passed. Revert reuses it.
	health struct {
		path    string
		timeout time.Duration
	}
}

// keyring returns what the node trusts.
func (s *Server) keyring() *keys.Keyring {
	if s.Keyring != nil {
		return s.Keyring
	}
	s.imageKeyring.once.Do(func() {
		// A keyring with nothing stored cannot fail.
		s.imageKeyring.keyring, _ = keys.NewKeyring(s.Keys, nil, nil)
	})
	return s.imageKeyring.keyring
}

// signers returns the Ed25519 keys that may sign for scope, on app for
// ScopeDeploy. A key limited to some apps may not deploy with no app named.
func (s *Server) signers(scope, app string) []ed25519.PublicKey {
	return s.keyring().Keys(scope, app)
}

// signedBy reports whether a key that may deploy this store's app made
// signature over data.
func (s *Server) signedBy(data, signature []byte) bool {
	return signedBy(s.signers(keys.ScopeDeploy, s.appName()), data, signature)
}

// requireClient returns nil if the client of r may act with scope, on this
// store's app for ScopeDeploy. TLS has already checked that it holds its key.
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
	return s.keyring().Allows(keys.Ed25519Key(presented), scope, app)
}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KindService marks a background service: a release with no port and no
// health path, which runs beside the node's one HTTP app.
const KindService = apprelease.KindService

// KindHelper marks a helper: a release that GoHost stores as it stores a
// service's, among the services, and never starts. An app release that lists it in its manifest
// finds its executable at /helpers/<name> and may run it, as the app's user.
const KindHelper = apprelease.KindHelper

// uploading allows one upload at a time on the node, to the app or to any
// service. Each is held in memory, so this bounds what uploads can use.
var uploading sync.Mutex

// Handler prepares the release store and returns the deploy API. Call it
// once, before serving requests. The API works when no release could start,
// so that a deploy or rollback can recover the host.
func (s *Server) Handler() http.Handler {
	s.prepare(Selected(s.Root))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.limited(limitStatus, s.status))
	mux.HandleFunc("GET /v1/releases", s.limited(limitRead, s.list))
	mux.HandleFunc("PUT /v1/releases/{sha256}", s.limited(limitDeploy, s.upload))
	mux.HandleFunc("POST /v1/releases/{sha256}/activate", s.limited(limitDeploy, s.activate))
	mux.HandleFunc("POST /v1/rollback", s.limited(limitDeploy, s.activate))
	mux.HandleFunc("PUT /v1/config", s.limited(limitDeploy, s.putConfig))
	mux.HandleFunc("GET /v1/keys", s.limited(limitRead, s.keyLists))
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
		s.result = activation{SHA256: current, State: "active"}
	}
}

// ErrNoRelease means the store has no selection, as on a new node before its
// first deploy.
var ErrNoRelease = errors.New("no release has been deployed")

// Selected returns the release to start at boot from the store at root. It
// returns an error if the selection or that release is unusable, along with
// the release ID when the selection names one.
func Selected(root string) (string, error) {
	store := &Server{Root: root}
	current, _, err := store.selection()
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoRelease
	}
	if err != nil {
		return "", fmt.Errorf("read release selection: %w", err)
	}
	err = store.checkRelease(current)
	if err != nil {
		return current, fmt.Errorf("selected release %s: %w", current, err)
	}
	return current, nil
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

// selection reads the current release and the previous one, which is empty
// before a second activation.
func (s *Server) selection() (string, string, error) {
	data, err := os.ReadFile(filepath.Join(s.Root, "selection"))
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 3 || lines[2] != "" || !apprelease.ValidName(lines[0]) || lines[1] != "" && !apprelease.ValidName(lines[1]) {
		return "", "", errors.New("invalid release selection")
	}
	return lines[0], lines[1], nil
}

func (s *Server) checkRelease(id string) error {
	if !apprelease.ValidName(id) {
		return errors.New("invalid release ID")
	}
	dir := filepath.Join(s.Root, "releases", id)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("release directory is unavailable")
	}
	info, err = os.Lstat(filepath.Join(dir, "app"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("release executable is unavailable")
	}
	return nil
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(s.Root, "releases"))
	// A service that has never been deployed has no store yet.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fail(w, 500, "storage", "could not list releases")
		return
	}
	type release struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256,omitempty"`
	}
	releases := []release{}
	for _, entry := range entries {
		if entry.IsDir() && s.checkRelease(entry.Name()) == nil {
			item := release{ID: entry.Name()}
			if digest.MatchString(item.ID) {
				item.SHA256 = item.ID
			}
			releases = append(releases, item)
		}
	}
	writeJSON(w, 200, map[string]any{"releases": releases})
}
