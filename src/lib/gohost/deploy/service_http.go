package deploy

import (
	"fmt"
	"net/http"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

type storeHandler func(*Server, http.ResponseWriter, *http.Request)

// The app and named stores share handlers, with separate limits per route.
func (s *Server) storeRoutes(mux *http.ServeMux) {
	route := func(method, path string, limit requestLimit, handle storeHandler) {
		mux.HandleFunc(method+" /v1"+path, s.limited(limit, func(w http.ResponseWriter, r *http.Request) {
			handle(s, w, r)
		}))
		if s.Services != nil {
			create := method != "GET" || path != "/releases"
			mux.HandleFunc(method+" /v1/services/{name}"+path, s.limited(limit, s.Services.serve(handle, create)))
		}
	}
	route("GET", "/status", limitStatus, (*Server).status)
	route("GET", "/releases", limitRead, (*Server).list)
	route("PUT", "/releases/{sha256}", limitDeploy, (*Server).upload)
	route("POST", "/releases/{sha256}/activate", limitDeploy, (*Server).activate)
}

// serve finds the service a request names and passes it to handler.
func (s *Services) serve(handler storeHandler, create bool) http.HandlerFunc {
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
		store, err := s.acquire(name, kind, create)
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
