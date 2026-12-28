package deploy

import (
	"fmt"
	"net/http"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

const listReleases = "GET /v1/services/{name}/releases"

func (s *Services) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services/{name}/status", s.node.limited(limitStatus, s.serve((*Server).status)))
	mux.HandleFunc(listReleases, s.node.limited(limitRead, s.serve((*Server).list)))
	mux.HandleFunc("PUT /v1/services/{name}/releases/{sha256}", s.node.limited(limitDeploy, s.serve((*Server).upload)))
	mux.HandleFunc("POST /v1/services/{name}/releases/{id}/activate", s.node.limited(limitDeploy, s.serve((*Server).activate)))
	mux.HandleFunc("POST /v1/services/{name}/rollback", s.node.limited(limitDeploy, s.serve((*Server).activate)))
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
