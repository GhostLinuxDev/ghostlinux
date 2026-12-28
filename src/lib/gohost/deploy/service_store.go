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
	var manifest struct {
		Kind string `json:"kind"`
	}
	if err == nil && json.Unmarshal(data, &manifest) == nil && manifest.Kind == KindHelper {
		return KindHelper
	}
	return KindService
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
	return errors.Is(err, fs.ErrNotExist) || err == nil && len(entries) == 0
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
func (s *Services) acquire(name, kind string, create bool) (*serviceStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if store := s.stores[name]; store != nil {
		if store.removing {
			return nil, errStoreBusy
		}
		if kind == "" || kind == store.server.Kind {
			store.requests++
			return store, nil
		}
		if store.requests != 0 || !store.server.empty() {
			return nil, errOtherKind
		}
	}
	// Listing releases needs neither a nonce nor an empty store.
	if !create {
		return nil, nil
	}
	if kind == "" {
		kind = KindService
	}
	delete(s.stores, name) // Replace an empty store of the other kind.
	s.forgetEmpty()
	store := s.add(name, kind)
	store.server.prepare(Selected(store.server.Root))
	store.requests = 1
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
		return nil, errNonce
	}
	store.removing = true
	return store, nil
}

// A store being removed is unavailable. Caller holds Services.mu.
func (store *serviceStore) current() string {
	if store.removing {
		return ""
	}
	store.server.mu.Lock()
	defer store.server.mu.Unlock()
	return store.server.running
}

// current snapshots services and helpers in a single pass.
func (s *Services) current() (services, helpers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	services, helpers = map[string]string{}, map[string]string{}
	for name, store := range s.stores {
		id := store.current()
		if id == "" {
			continue
		}
		if store.server.Kind == KindHelper {
			helpers[name] = id
		} else {
			services[name] = id
		}
	}
	return services, helpers
}
