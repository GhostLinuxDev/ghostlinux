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
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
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

var releaseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KindService marks a background service: a release with no port and no
// health path, which runs beside the node's one HTTP app.
const KindService = "service"

// KindHelper marks a helper: a release that GoHost stores as it stores a
// service's, among the services, and never starts. An app release that lists it in its manifest
// finds its executable at /helpers/<name> and may run it, as the app's user.
const KindHelper = "helper"

// uploading allows one upload at a time on the node, to the app or to any
// service. Each is held in memory, so this bounds what uploads can use.
var uploading sync.Mutex

// Handler prepares the release store and returns the deploy API. Call it
// once, before serving requests. The API works when no release could start,
// so that a deploy or rollback can recover the host.
func (s *Server) Handler() http.Handler {
	s.prepare()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.limited(limitStatus, s.status))
	mux.HandleFunc("GET /v1/releases", s.limited(limitRead, s.list))
	mux.HandleFunc("PUT /v1/releases/{sha256}", s.limited(limitDeploy, s.upload))
	mux.HandleFunc("POST /v1/releases/{sha256}/activate", s.limited(limitDeploy, s.activate))
	mux.HandleFunc("POST /v1/rollback", s.limited(limitDeploy, s.rollback))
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
func (s *Server) prepare() {
	// Leftover staging only costs space, so it must not stop the API.
	err := s.removeAbandonedUploads()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("GoHost deploy: remove abandoned uploads: %v", err)
	}
	err = s.removeAbandonedUpgrades()
	if err != nil {
		log.Printf("GoHost deploy: remove abandoned system files: %v", err)
	}
	current, err := Selected(s.Root)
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
	if len(lines) != 3 || lines[2] != "" || !releaseID.MatchString(lines[0]) || lines[1] != "" && !releaseID.MatchString(lines[1]) {
		return "", "", errors.New("invalid release selection")
	}
	return lines[0], lines[1], nil
}

func (s *Server) checkRelease(id string) error {
	if !releaseID.MatchString(id) {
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

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// With nothing running, an unreadable selection is part of what to report.
	current, previous, err := s.selection()
	if err != nil && s.running != "" {
		fail(w, 500, "selection", "could not read release selection")
		return
	}
	result := map[string]any{
		"app": s.App, "current": s.running, "previous": previous, "selected": current,
		"activation": s.result,
	}
	if s.nonce == "" {
		s.nonce = newNonce()
	}
	result["nonce"] = s.nonce
	// ghost names a release by the ID apprelease gives it to a node that
	// says so, and by its executable's SHA-256 to one that does not.
	result["release_ids"] = apprelease.IDs
	// ghost sends max_release_mb only to a node that takes it.
	result["max_release_mb"] = MaxReleaseMB
	if versions := s.keyring().Versions(); len(versions) != 0 {
		result["key_lists"] = versions
	}
	result["trust"] = s.trust()
	if s.startupError != "" {
		result["startup_error"] = s.startupError
	}
	if s.configPending() {
		result["config_pending"] = true
	}
	if s.Restarts != nil {
		result["restarts"] = s.Restarts()
	}
	if s.Logs != nil {
		result["logs"] = s.Logs()
	}
	if s.Kind != "" {
		result["kind"] = s.Kind
	}
	if s.GoHost != "" {
		result["gohost"] = s.GoHost
	}
	if s.Updates != nil {
		result["updates"] = s.Updates()
	}
	if s.Initramfs != "" {
		result["initramfs"] = s.Initramfs
	}
	if s.Kernel != "" {
		result["kernel"] = s.Kernel
	}
	if s.KernelRelease != "" {
		result["kernel_release"] = s.KernelRelease
	}
	if s.Boot != nil {
		result["boot"] = s.Boot
	}
	if s.Uptime != nil {
		result["uptime_ms"] = s.Uptime().Milliseconds()
	}
	if s.Handshakes != nil {
		result["failed_handshakes"] = s.Handshakes()
	}
	if s.Connections != nil {
		result["connections"] = s.Connections()
	}
	if s.Services != nil {
		result["services"] = s.Services.current(KindService)
		helpers := s.Services.current(KindHelper)
		if len(helpers) != 0 {
			result["helpers"] = helpers
		}
	}
	disk, err := diskSpace(s.Root)
	if err == nil {
		// The app's store is the whole boot disk, so its status also says
		// what each part of it uses. A service's store is one part.
		if s.Kind == "" {
			disk.Used, err = diskUsage(s.Root)
			if err != nil {
				log.Printf("GoHost deploy: measure the boot disk: %v", err)
			}
		}
		result["disk"] = disk
	}
	if volume := s.volume(); volume != nil {
		result["volume"] = volume
	}
	writeJSON(w, 200, result)
}

// disk is the space on the disk that holds a store, in bytes. Free counts
// what GoHost, as root, can still write.
type disk struct {
	Size int64 `json:"size"`
	Free int64 `json:"free"`
	// Used is what each part of the boot disk takes, largest first.
	Used []diskPart `json:"used,omitempty"`
}

// diskPart is the space one part of the boot disk takes: boot, the app's
// releases, the services' releases, or the rest.
type diskPart struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// diskUsage returns the space each part of the store at root takes on disk:
// boot for the kernel, initramfs and GRUB, releases for the app's releases,
// services for every service's, and other for the rest.
func diskUsage(root string) ([]diskPart, error) {
	parts := map[string]int64{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		parts[diskPartName(rel)] += allocated(info)
		return nil
	})
	if err != nil {
		return nil, err
	}
	used := make([]diskPart, 0, len(parts))
	for name, bytes := range parts {
		used = append(used, diskPart{Name: name, Bytes: bytes})
	}
	sort.Slice(used, func(i, j int) bool {
		if used[i].Bytes != used[j].Bytes {
			return used[i].Bytes > used[j].Bytes
		}
		return used[i].Name < used[j].Name
	})
	return used, nil
}

// diskPartName names the part of the boot disk that the path rel, relative
// to the store, is in.
func diskPartName(rel string) string {
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	switch first {
	case "boot", "releases", "services":
		return first
	}
	return "other"
}

// allocated returns the space a file takes on disk, which for a small file
// is more than its size.
func allocated(info fs.FileInfo) int64 {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok {
		return int64(stat.Blocks) * 512
	}
	return info.Size()
}

// diskSpace returns the space on the disk that holds root.
func diskSpace(root string) (disk, error) {
	var stat syscall.Statfs_t
	err := syscall.Statfs(root, &stat)
	if err != nil {
		return disk{}, err
	}
	return disk{Size: int64(stat.Blocks) * int64(stat.Bsize), Free: int64(stat.Bfree) * int64(stat.Bsize)}, nil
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
