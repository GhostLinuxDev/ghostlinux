package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
)

type serviceStore struct {
	// Under Services.mu, keep the store registered while a handler uses it,
	// even before first upload.
	requests int
	removing bool
	server   *Server
	run      Service
	// added orders the stores by when each was made.
	added uint64
}

// First deploys need a nonce before upload. Bound empty stores so arbitrary names
// cannot exhaust memory.
const maxEmptyStores = 10

// The selected manifest suggests the kind. Verify its signature before use.
func storedKind(root, id string) string {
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

// add makes the store for a background service or a helper. The caller holds mu.
func (s *Services) add(name, kind string) *serviceStore {
	if s.stores == nil {
		s.stores = map[string]*serviceStore{}
	}
	logs := logbuffer.New(20) // One history per name, including service output.
	run := s.New(name, kind, logs)
	server := &Server{
		owner: s, Root: filepath.Join(s.Root, name),
		App: name, Kind: kind, Keyring: s.Keyring, Logs: logs,
		Activate: func(id, _ string, settle time.Duration, _ Signer, persist func() error) error {
			return run.Activate(id, settle, persist)
		},
		VolumeSpace: s.VolumeSpace,
	}
	// Only a supervised process has a restart count.
	if kind != KindHelper {
		server.Restarts = run.Restarts
	}
	s.added++
	store := &serviceStore{server: server, run: run, added: s.added}
	s.stores[name] = store
	return store
}

// record adds release events to the named store only. The app has its own log.
func (s *Server) record(id, message string) {
	if s.owner == nil {
		return
	}
	fmt.Fprintf(s.Logs.Writer(""), "GoHost %s %s %.12s: %s\n", s.Kind, s.App, id, message)
}

// Forgetting an empty store discards its nonce and recent logs.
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

// Caller holds mu. Evict oldest empty stores first. Stale nonces require retry.
func (s *Services) forgetEmpty() {
	var empty []*serviceStore
	for _, store := range s.stores {
		if store.requests == 0 && store.server.empty() {
			empty = append(empty, store)
		}
	}
	sort.Slice(empty, func(i, j int) bool { return empty[i].added < empty[j].added })
	for len(empty) >= maxEmptyStores {
		delete(s.stores, empty[0].server.App)
		empty = empty[1:]
	}
}

var errOtherKind = errors.New("the name belongs to a store of another kind")

var errStoreBusy = errors.New("service store is busy")

// Empty stores adopt the requested kind. A blank kind accepts the existing one,
// but explicit mismatches fail.
func (s *Services) acquire(name, kind string) (*serviceStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	store := s.stores[name]
	if store != nil && store.removing {
		return nil, errStoreBusy
	}
	if store != nil && kind != "" && store.server.Kind != kind {
		if store.requests != 0 || !store.server.empty() {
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
		id, err := Selected(filepath.Join(s.Root, name))
		store = s.add(name, kind)
		store.server.prepare(id, err)
	}
	store.requests++
	return store, nil
}

func (s *Services) release(store *serviceStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	store.requests--
}

// Block new handlers during removal. Caller holds a request and the upload lock.
// Check activation under the store lock because it can outlive its request.
func (s *Services) reserveRemoval(server *Server, nonce string) (*serviceStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	store := s.stores[server.App]
	if store == nil || store.server != server || store.requests != 1 {
		return nil, errStoreBusy
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.result.State == "activating" {
		return nil, ErrBusy
	}
	if !server.useNonce(nonce) {
		return nil, errors.New("deploy intent was not signed for this host's current one-time value; read the status and sign again")
	}
	store.removing = true
	return store, nil
}

// current snapshots services and helpers in a single pass.
func (s *Services) current() (services, helpers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	services, helpers = map[string]string{}, map[string]string{}
	for name, store := range s.stores {
		if store.removing {
			continue
		}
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
