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
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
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
	// Keys are the image's deploy keys, used when there is no Keyring.
	Keys    []ed25519.PublicKey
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

type serviceStore struct {
	server *Server
	run    Service
	// added orders the stores by when each was made.
	added uint64
}

// maxEmptyStores is how many services with nothing on the disk the node
// remembers. A request for any name makes a store, which a first deploy
// needs: it reads the status, and its one-time value, before it uploads.
// Without a limit, requests for made-up names would fill memory.
const maxEmptyStores = 10

// storedKind returns the kind of the store at root, which its selected
// release's manifest names. The manifest is checked, with its signature,
// before the release is used, so a wrong answer here starts nothing.
func storedKind(root string) string {
	id, _ := Selected(root)
	if id == "" {
		return KindService
	}
	data, err := os.ReadFile(filepath.Join(root, "releases", id, "manifest.json"))
	if err != nil {
		return KindService
	}
	var manifest struct {
		Kind string `json:"kind"`
	}
	err = json.Unmarshal(data, &manifest)
	if err != nil || manifest.Kind != KindHelper {
		return KindService
	}
	return KindHelper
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
		kind := storedKind(root)
		run := s.New(name, kind)
		id, bootErr := Selected(root)
		if errors.Is(bootErr, ErrNoRelease) {
			// A removal or a first upload that never finished.
			bootErr = nil
		} else if bootErr == nil {
			if kind == KindHelper {
				// A helper never starts: Start only checks its release.
				log.Printf("GoHost services: checking helper %s release %s", name, id)
			} else {
				log.Printf("GoHost services: starting %s %s release %s", kind, name, id)
			}
			bootErr = run.Start(id)
		}
		if bootErr != nil && kind == KindHelper {
			log.Printf("GoHost services: helper %s cannot be used: %v", name, bootErr)
		} else if bootErr != nil {
			log.Printf("GoHost services: %s did not start: %v", name, bootErr)
		}
		s.add(name, kind, run, bootErr)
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

// add makes the store for a background service or a helper. The caller holds mu.
func (s *Services) add(name, kind string, run Service, bootErr error) *serviceStore {
	if s.stores == nil {
		s.stores = map[string]*serviceStore{}
	}
	server := &Server{
		owner: s,
		Root:  filepath.Join(s.Root, name), App: name, Kind: kind, Keys: s.Keys, Keyring: s.Keyring,
		Activate: func(id, _ string, settle time.Duration, _ Signer, persist func() error) error {
			return run.Activate(id, settle, persist)
		},
		BootError:   bootErr,
		VolumeSpace: s.VolumeSpace,
	}
	// A helper is no process, so its status has no restarts and no output.
	if kind != KindHelper {
		server.Restarts, server.Logs = run.Restarts, run.Logs
	}
	server.prepare()
	s.added++
	store := &serviceStore{server: server, run: run, added: s.added}
	s.stores[name] = store
	return store
}

// empty reports whether the store holds no release and runs nothing, so
// that forgetting it loses only a one-time value.
func (s *Server) empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running != "" || s.result.State == "activating" {
		return false
	}
	// An upload makes this folder, and nothing else does.
	entries, err := os.ReadDir(filepath.Join(s.Root, "releases"))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return len(entries) == 0
}

// forgetEmpty makes room for one more empty store by forgetting the oldest
// ones past the limit. A deploy that had read the status of a forgotten
// store is refused, and works when it is run again. The caller holds mu.
func (s *Services) forgetEmpty() {
	var empty []*serviceStore
	for _, store := range s.stores {
		if store.server.empty() {
			empty = append(empty, store)
		}
	}
	sort.Slice(empty, func(i, j int) bool { return empty[i].added < empty[j].added })
	for len(empty) >= maxEmptyStores {
		delete(s.stores, empty[0].server.App)
		empty = empty[1:]
	}
}

// errOtherKind means a client asked for a store as one kind when it holds
// releases of the other.
var errOtherKind = errors.New("the name belongs to a store of another kind")

// store returns the store for a background service or a helper, which need not exist
// on the disk. kind is the kind the client asked for, or "" for whatever
// the store is. An empty store becomes that kind, and one that holds
// releases of the other kind is refused.
func (s *Services) store(name, kind string) (*serviceStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	store := s.stores[name]
	if store != nil && kind != "" && store.server.Kind != kind {
		if !store.server.empty() {
			return nil, errOtherKind
		}
		delete(s.stores, name)
		store = nil
	}
	if store == nil {
		if kind == "" {
			kind = KindService
		}
		s.forgetEmpty()
		store = s.add(name, kind, s.New(name, kind), nil)
	}
	return store, nil
}

// current snapshots services and helpers in a single pass.
func (s *Services) current() (services, helpers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	services, helpers = map[string]string{}, map[string]string{}
	for name, store := range s.stores {
		server := store.server
		server.mu.Lock()
		id := server.running
		server.mu.Unlock()
		if id == "" {
			continue
		}
		if server.Kind == KindHelper {
			helpers[name] = id
		} else {
			services[name] = id
		}
	}
	return services, helpers
}

func (s *Services) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services/{name}/status", s.node.limited(limitStatus, s.serve((*Server).status)))
	mux.HandleFunc("GET /v1/services/{name}/releases", s.node.limited(limitRead, s.serve((*Server).list)))
	mux.HandleFunc("PUT /v1/services/{name}/releases/{sha256}", s.node.limited(limitDeploy, s.serve((*Server).upload)))
	mux.HandleFunc("POST /v1/services/{name}/releases/{sha256}/activate", s.node.limited(limitDeploy, s.serve((*Server).activate)))
	mux.HandleFunc("POST /v1/services/{name}/rollback", s.node.limited(limitDeploy, s.serve((*Server).rollback)))
	mux.HandleFunc("DELETE /v1/services/{name}", s.node.limited(limitDeploy, s.serve(s.remove)))
}

// hasHelper reports whether the node has a selected release of the helper
// called name.
func (s *Services) hasHelper(name string) bool {
	s.mu.Lock()
	store := s.stores[name]
	s.mu.Unlock()
	if store == nil || store.server.Kind != KindHelper {
		return false
	}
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

// serve finds the service a request names and passes it to handler.
func (s *Services) serve(handler func(*Server, http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !apprelease.ValidName(name) {
			fail(w, 400, "invalid_service", "expected a service name")
			return
		}
		// A service needs a node that ghost enrol has set up.
		if s.node.appName() == "" {
			failNotSetUp(w)
			return
		}
		kind := r.URL.Query().Get("kind")
		if kind != "" && kind != KindService && kind != KindHelper {
			fail(w, 400, "invalid_kind", "expected the kind service or helper")
			return
		}
		store, err := s.store(name, kind)
		if err != nil {
			fail(w, 409, "other_kind", fmt.Sprintf("%s is not a %s on this node: a background service and a helper cannot share a name", name, kind))
			return
		}
		handler(store.server, w, r)
	}
}

// remove stops a service and deletes its store. It needs a signed intent
// that names the service and asks for its removal.
func (s *Services) remove(server *Server, w http.ResponseWriter, r *http.Request) {
	signed, ok := server.readIntent(w, r)
	if !ok {
		return
	}
	if !signed.Remove || signed.Release != "" {
		fail(w, 403, "intent", "deploy intent does not ask for a removal")
		return
	}
	// Read before mu is taken: the node's status takes its own lock first.
	if server.Kind == KindHelper && s.node.ListsHelper(server.App) {
		fail(w, 409, "helper_in_use", "the app's running release lists this helper: deploy a release of the app without it first")
		return
	}
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "a release is being uploaded; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	store := s.stores[server.App]
	if store == nil || store.server != server {
		fail(w, 409, "removed", "the service was removed by another request")
		return
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.result.State == "activating" {
		fail(w, 409, "activation_busy", "a release is being activated")
		return
	}
	if !server.useNonce(signed.Nonce) {
		fail(w, 403, "intent", "deploy intent was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	store.run.Stop()
	delete(s.stores, server.App)
	err := os.RemoveAll(server.Root)
	server.diskChanged()
	if err == nil {
		err = storage.SyncDir(s.Root)
	}
	if errors.Is(err, fs.ErrNotExist) {
		// Nothing was ever stored for it.
		err = nil
	}
	if err != nil {
		log.Printf("GoHost services: remove %s: %v", server.App, err)
		fail(w, 500, "storage", "the service was stopped, but its releases could not all be deleted")
		return
	}
	log.Printf("GoHost services: removed %s", server.App)
	writeJSON(w, 200, map[string]bool{"removed": true})
}
