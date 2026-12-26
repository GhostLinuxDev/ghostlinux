package deploy

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

func (s *Services) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services/{name}/status", s.node.limited(limitStatus, s.serve((*Server).status)))
	mux.HandleFunc("GET /v1/services/{name}/releases", s.node.limited(limitRead, s.serve((*Server).list)))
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
		store, err := s.acquire(name, kind)
		if errors.Is(err, errStoreBusy) {
			fail(w, 409, "service_busy", "the service is being removed, retry when removal finishes")
			return
		}
		if err != nil {
			fail(w, 409, "other_kind", fmt.Sprintf("%s is not a %s on this node: a background service and a helper cannot share a name", name, kind))
			return
		}
		defer s.release(store)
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
	store, err := s.reserveRemoval(server, signed.Nonce)
	switch err {
	case nil:
	case errStoreBusy:
		fail(w, 409, "service_busy", "another request is using the service, retry when it finishes")
		return
	case ErrBusy:
		fail(w, 409, "activation_busy", "a release is being activated")
		return
	default:
		fail(w, 403, "intent", err.Error())
		return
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
