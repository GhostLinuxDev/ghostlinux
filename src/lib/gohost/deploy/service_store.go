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
	Store
	run Service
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

// Caller holds Services.mu.
func (node *Server) addService(name, kind string) *serviceStore {
	s := node.Services
	if s.stores == nil {
		s.stores = map[string]*serviceStore{}
	}
	logs := logbuffer.New(20) // One history per name, including service output.
	root := filepath.Join(s.Root, name)
	run := s.New(root, Trust{App: name, Kind: kind, Keyring: node.Keyring}, logs)
	s.added++
	store := &serviceStore{run: run, added: s.added}
	store.Store = Store{
		usage: &node.disk, Root: root,
		App: name, Kind: kind, Keyring: node.Keyring, Logs: logs,
		Activate: func(id, _ string, settle time.Duration, _ Signer, persist func() error) error {
			return run.Activate(id, settle, persist)
		},
	}
	// Only a supervised process has a restart count.
	if kind != KindHelper {
		store.Restarts = run.Restarts
	}
	s.stores[name] = store
	return store
}

// record adds release events to the named store only. The app has its own log.
func (s *Store) record(id, message string) {
	if s.Kind == "" {
		return
	}
	fmt.Fprintf(s.Logs.Writer(""), "GoHost %s %s %.12s: %s\n", s.Kind, s.App, id, message)
}

// Forgetting an empty store discards its nonce and recent logs.
func (s *Store) empty() bool {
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
		if store.requests == 0 && store.empty() {
			empty = append(empty, store)
		}
	}
	sort.Slice(empty, func(i, j int) bool { return empty[i].added < empty[j].added })
	for len(empty) >= maxEmptyStores {
		delete(s.stores, empty[0].App)
		empty = empty[1:]
	}
}

var errOtherKind = errors.New("the name belongs to a store of another kind")

// Empty stores adopt the requested kind. A blank kind accepts the existing one,
// but explicit mismatches fail.
func (node *Server) acquireService(name, kind string, create bool) (*serviceStore, error) {
	s := node.Services
	s.mu.Lock()
	defer s.mu.Unlock()
	if store := s.stores[name]; store != nil {
		if kind == "" || kind == store.Kind {
			store.requests++
			return store, nil
		}
		if store.requests != 0 || !store.empty() {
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
	store := node.addService(name, kind)
	store.prepare(Selected(store.Root))
	store.requests = 1
	return store, nil
}

func (s *Services) release(store *serviceStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	store.requests--
}

// Caller holds Services.mu.
func (store *serviceStore) current() string {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.running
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
		if store.Kind == KindHelper {
			helpers[name] = id
		} else {
			services[name] = id
		}
	}
	return services, helpers
}
