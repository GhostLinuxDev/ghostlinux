package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// maxKeyList is the largest request PUT /v1/keys takes. A hybrid root's
// public key is about 2 KB and its signature about 3 KB.
const maxKeyList = 256 << 10

// keyListRequest gives the node a key list. With roots, it is the node's
// first list of that name, which it trusts within scopes. Without, it is the
// next version of a list the node holds.
type keyListRequest struct {
	Grant  []byte           `json:"grant,omitempty"`
	List   keys.Envelope    `json:"list"`
	Roots  []keys.PublicKey `json:"roots,omitempty"`
	Scopes []string         `json:"scopes,omitempty"`
}

// keyLists reports the version of each key list the node holds.
func (s *Server) keyLists(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"roots": s.keyring().HasRoots(), "lists": s.keyring().Versions()})
}

// putKeyList takes a key list. Giving the node roots needs a client that may
// enrol, and the list must name that client as one that may still enrol, so
// that the operator is not shut out. A later version needs only a root's
// signature, checked against the version the node holds.
func (s *Server) putKeyList(w http.ResponseWriter, r *http.Request) {
	var request keyListRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxKeyList)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		fail(w, 400, "key_list", "expected a signed key list")
		return
	}
	if s.Keyring == nil {
		fail(w, 409, "key_list", "this node keeps no key lists")
		return
	}
	if len(request.Roots) == 0 {
		if s.Rotate != nil {
			if err := s.Rotate(request.List); err != nil {
				fail(w, 403, "key_list", err.Error())
				return
			}
		}
		list, changed, err := s.Keyring.Update(request.List)
		if err != nil {
			fail(w, 403, "key_list", err.Error())
			return
		}
		if changed {
			log.Printf("GoHost deploy: took version %d of the %s key list", list.Version, list.Name)
		}
		writeJSON(w, 200, map[string]any{"name": list.Name, "version": list.Version, "changed": changed})
		return
	}
	err = s.requireClient(r, keys.ScopeEnrol)
	if err != nil {
		fail(w, 403, "key", err.Error())
		return
	}
	presented := keys.Ed25519Key(r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey))
	first, err := keys.AcceptFirst(request.List, request.Roots, time.Now())
	if err == nil {
		err = first.Allows(presented, keys.ScopeEnrol, "", time.Now())
		if err != nil {
			err = errors.New("the key list does not let the key giving it enrol, which would shut it out: " + err.Error())
		}
	}
	if err != nil {
		fail(w, 403, "key_list", err.Error())
		return
	}
	if s.AddRoots != nil {
		data, err := json.Marshal(keys.Grant{List: request.List, Roots: request.Roots, Scopes: request.Scopes})
		if err == nil {
			err = s.AddRoots(data, request.Grant)
		}
		if err != nil {
			fail(w, 403, "key_list", err.Error())
			return
		}
	}
	list, err := s.Keyring.Install(request.Scopes, request.Roots, request.List)
	if err != nil {
		fail(w, 403, "key_list", err.Error())
		return
	}
	log.Printf("GoHost deploy: given roots, and version %d of the %s key list; the image's deploy keys are no longer trusted", list.Version, list.Name)
	writeJSON(w, 200, map[string]any{"name": list.Name, "version": list.Version, "changed": true})
}
