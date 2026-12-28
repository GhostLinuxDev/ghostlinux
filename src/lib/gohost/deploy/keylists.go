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

// Allow about 2 KB per hybrid root key and 3 KB per signature.
const maxKeyList = 256 << 10

// Roots establish initial trust and scopes. Later revisions use existing roots.
type keyListRequest struct {
	Grant  []byte           `json:"grant,omitempty"`
	List   keys.Envelope    `json:"list"`
	Roots  []keys.PublicKey `json:"roots,omitempty"`
	Scopes []string         `json:"scopes,omitempty"`
}

// Initial enrolment must preserve the caller's enrolment rights. Updates require a
// signature trusted by the current list.
func (s *Server) updateKeyList(w http.ResponseWriter, r *http.Request) {
	var request keyListRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxKeyList)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		fail(w, 400, "key_list", "expected a signed key list")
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
