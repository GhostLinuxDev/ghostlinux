package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// Server owns the node API and embeds the app's release store.
type Server struct {
	Store
	Services *Services

	// VolumeSpace reports mounted capacity and free bytes.
	VolumeSpace func(name string) (size, free int64, ok bool)
	disk        usageCache
	restarting  bool // Guarded by the app store lock.

	// Install sends init the boot pair. Scheduled updates use the staged
	// channel manifest for authorization.
	Install func(kernel, initramfs, manifest []byte, proof intent.Signed) error
	// Challenge, AddRoots and Rotate keep the durable trust state in init.
	Challenge func() string
	AddRoots  func([]byte, []byte) error
	Rotate    func(keys.Envelope) error

	// Configure applies a node's first settings, which arrive after boot.
	Configure func(settings.Node) error
	// Claim restricts rootless nodes to the claim API, open to any client.
	Claim *Claim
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

// Serialize uploads and system changes node-wide. Lock in order of
// uploading, Services.mu, then Store.mu. Never look up another store while
// holding Store.mu.
var uploading sync.Mutex

type storeHandler func(*Store, http.ResponseWriter, *http.Request)

// Handler initializes the store once before serving. Keep the API available for
// recovery even if startup failed.
func (s *Server) Handler() http.Handler {
	if s.Keyring == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fail(w, http.StatusServiceUnavailable, "keyring", "missing deploy keyring")
		})
	}
	current, err := Selected(s.Root)
	if s.App == "" {
		err = settings.ErrNone
	} else if s.BootError != nil {
		err = s.BootError
	}
	s.usage = &s.disk
	s.prepare(current, err)

	// Shared operations have separate rate limits for app and service routes.
	mux := http.NewServeMux()
	route := func(method, path string, limit requestLimit, handle storeHandler) {
		mux.HandleFunc(method+" /v1"+path, s.limited(limit, func(w http.ResponseWriter, r *http.Request) {
			handle(&s.Store, w, r)
		}))
		if s.Services != nil {
			create := method != "GET" || path != "/releases"
			mux.HandleFunc(method+" /v1/services/{name}"+path, s.limited(limit, s.serveService(handle, create)))
		}
	}
	route("GET", "/status", limitStatus, s.status)
	route("GET", "/releases", limitRead, (*Store).list)
	route("PUT", "/releases/{sha256}", limitDeploy, s.upload)
	route("POST", "/releases/{sha256}/activate", limitDeploy, s.activate)

	mux.HandleFunc("PUT /v1/config", s.limited(limitDeploy, s.updateConfig))
	mux.HandleFunc("PUT /v1/keys", s.limited(limitTrust, s.updateKeyList))
	mux.HandleFunc("GET /v1/claim", s.limited(limitClaim, s.claim))
	mux.HandleFunc("POST /v1/claim", s.limited(limitClaim, s.acceptClaim))
	mux.HandleFunc("GET /v1/identity", s.limited(limitRead, s.identity))
	mux.HandleFunc("PUT /v1/identity", s.limited(limitTrust, s.updateIdentity))
	if s.Restart != nil {
		if s.Release != nil {
			mux.HandleFunc("PUT /v1/system/release", s.limited(limitTrust, s.upgrade))
		}
		mux.HandleFunc("POST /v1/system/restart", s.limited(limitTrust, s.restart))
	}
	return s.claimGate(mux)
}

func (s *Server) serveService(handler storeHandler, create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !apprelease.ValidName(name) {
			fail(w, 400, "invalid_service", "expected a service name")
			return
		}
		// A service needs a node that ghost enrol has set up.
		if s.appName() == "" {
			failNotSetUp(w)
			return
		}
		kind := r.URL.Query().Get("kind")
		if kind != "" && kind != KindService && kind != KindHelper {
			fail(w, 400, "invalid_kind", "expected the kind service or helper")
			return
		}
		store, err := s.acquireService(name, kind, create)
		if err != nil {
			fail(w, 409, "other_kind", fmt.Sprintf("%s is not a %s on this node: a background service and a helper cannot share a name", name, kind))
			return
		}
		if store == nil {
			// Settings restored after boot can leave releases outside the registry.
			handler(&Store{Root: filepath.Join(s.Services.Root, name)}, w, r)
			return
		}
		defer s.Services.release(store)
		handler(&store.Store, w, r)
	}
}

// failNotSetUp answers a request that needs the node's settings.
func failNotSetUp(w http.ResponseWriter) {
	fail(w, 409, "not_set_up", settings.ErrNone.Error())
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(dst)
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
