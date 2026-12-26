package deploy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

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
func (s *Services) add(name, kind string, run Service, id string, bootErr error) *serviceStore {
	if s.stores == nil {
		s.stores = map[string]*serviceStore{}
	}
	server := &Server{
		owner: s,
		Root:  filepath.Join(s.Root, name), App: name, Kind: kind, Keyring: s.Keyring,
		Activate: func(id, _ string, settle time.Duration, _ Signer, persist func() error) error {
			return run.Activate(id, settle, persist)
		},

		VolumeSpace: s.VolumeSpace,
	}
	// A helper is no process, so its status has no restarts and no output.
	if kind != KindHelper {
		server.Restarts, server.Logs = run.Restarts, run.Logs
	}
	server.prepare(id, bootErr)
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
		id, err := Selected(filepath.Join(s.Root, name))
		store = s.add(name, kind, s.New(name, kind), id, err)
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
