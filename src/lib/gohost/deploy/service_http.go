package deploy

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

const listReleases = "GET /v1/services/{name}/releases"

func (s *Services) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services/{name}/status", s.node.limited(limitStatus, s.serve((*Server).status)))
	mux.HandleFunc(listReleases, s.node.limited(limitRead, s.serve((*Server).list)))
	mux.HandleFunc("PUT /v1/services/{name}/releases/{sha256}", s.node.limited(limitDeploy, s.serve((*Server).upload)))
	mux.HandleFunc("POST /v1/services/{name}/releases/{sha256}/activate", s.node.limited(limitDeploy, s.serve((*Server).activate)))
	mux.HandleFunc("POST /v1/services/{name}/rollback", s.node.limited(limitDeploy, s.serve((*Server).activate)))
	mux.HandleFunc("DELETE /v1/services/{name}", s.node.limited(limitDeploy, s.serve(s.remove)))
}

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
		store, err := s.acquire(name, kind, r.Pattern != listReleases)
		if errors.Is(err, errStoreBusy) {
			fail(w, 409, "service_busy", "the service is being removed, retry when removal finishes")
			return
		}
		if err != nil {
			fail(w, 409, "other_kind", fmt.Sprintf("%s is not a %s on this node: a background service and a helper cannot share a name", name, kind))
			return
		}
		if store == nil {
			// Settings restored after boot can leave releases outside the registry.
			handler(&Server{Root: filepath.Join(s.Root, name)}, w, r)
			return
		}
		defer s.release(store)
		handler(store.server, w, r)
	}
}

// ErrHelperInUse protects helpers required by the running app.
var ErrHelperInUse = errors.New("the app's running release lists this helper: deploy a release of the app without it first")

// Removal requires a signed intent naming the service.
func (s *Services) remove(server *Server, w http.ResponseWriter, r *http.Request) {
	signed, ok := server.readIntent(w, r)
	if !ok {
		return
	}
	if !signed.Remove || signed.Release != "" {
		fail(w, 403, "intent", "deploy intent does not ask for a removal")
		return
	}
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "a release is being uploaded; try again when it has finished")
		return
	}
	remove := func() error { return s.removeStore(server, signed.Nonce) }
	var err error
	switch {
	case server.Kind != KindHelper:
		err = remove()
	case s.RemoveHelper == nil:
		err = ErrHelperInUse
	default:
		err = s.RemoveHelper(server.App, remove)
	}
	uploading.Unlock()
	switch err {
	case nil:
		log.Printf("GoHost services: removed %s", server.App)
		writeJSON(w, 200, map[string]bool{"removed": true})
	case ErrHelperInUse:
		fail(w, 409, "helper_in_use", err.Error())
	case errStoreBusy:
		fail(w, 409, "service_busy", "another request is using the service, retry when it finishes")
	case ErrBusy:
		fail(w, 409, "activation_busy", "a release is being activated")
	case errNonce:
		fail(w, 403, "intent", err.Error())
	default:
		log.Printf("GoHost services: remove %s: %v", server.App, err)
		fail(w, 500, "storage", "could not delete all releases")
	}
}

func (s *Services) removeStore(server *Server, nonce string) error {
	store, err := s.reserveRemoval(server, nonce)
	if err != nil {
		return err
	}
	store.run.Stop()
	err = os.RemoveAll(server.Root)
	server.diskChanged()
	if err == nil {
		err = storage.SyncDir(s.Root)
	}
	s.mu.Lock()
	delete(s.stores, server.App)
	s.mu.Unlock()
	if errors.Is(err, fs.ErrNotExist) {
		// Nothing was ever stored for it.
		return nil
	}
	return err
}
