package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// maxWrongCodes is how many wrong codes a node takes before it makes a new
// one.
const maxWrongCodes = 5

// claimInterval is how often a node takes a claim.
const claimInterval = time.Second

// DelegatedClaim keeps the console secret in init. Manager checks the
// client against the offered list before init commits it.
func DelegatedClaim(fingerprint string, offer func() ([]byte, error), take func(claim.Request) (string, error)) (*Claim, error) {
	c := &Claim{fingerprint: fingerprint, offer: offer, take: take, clock: time.Now}
	if err := c.renew(); err != nil {
		return nil, err
	}
	return c, nil
}

// A Claim holds a pending first enrolment for a node with no roots.
type Claim struct {
	offer func() ([]byte, error)
	take  func(claim.Request) (string, error)
	// fingerprint is the node's key, which each code's check is over.
	fingerprint string
	// announce shows a new code on the node's console, and nowhere else.
	announce func(code string)
	// clock is the time guesses are spaced against.
	clock func() time.Time

	mu    sync.Mutex
	salt  []byte
	key   []byte
	wrong int
	last  time.Time
}

// NewClaim makes the first code of a node whose key has fingerprint, and
// shows it with announce, which must write only to the console: the code is
// all it takes to claim the node.
func NewClaim(fingerprint string, announce func(code string)) (*Claim, error) {
	c := &Claim{fingerprint: fingerprint, announce: announce, clock: time.Now}
	err := c.renew()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// renew makes a new code, a secret and the check of the node key under it,
// and shows it. The caller holds mu, or has the only
// reference.
func (c *Claim) renew() error {
	if c.offer != nil {
		salt, err := c.offer()
		c.salt, c.wrong = salt, 0
		return err
	}
	secret, err := claim.NewCode()
	if err != nil {
		return err
	}
	salt, err := claim.NewSalt()
	if err != nil {
		return err
	}
	key, err := claim.Key(secret, salt)
	if err != nil {
		return err
	}
	c.salt, c.key, c.wrong = salt, key, 0
	c.announce(claim.Console(secret, claim.Check(key, c.fingerprint)))
	return nil
}

// unclaimed reports whether the node holds no roots and waits to be claimed
// with its code. It then serves only the claim API, to any client.
func (s *Server) unclaimed() bool {
	return s.Claim != nil && s.Keyring != nil && !s.Keyring.HasRoots()
}

// AllowClient returns nil if a client presenting key may connect to the
// deploy API: any client while the node waits to be claimed, and after that
// only a key the node's lists allow.
func (s *Server) AllowClient(key ed25519.PublicKey) error {
	if s.unclaimed() {
		return nil
	}
	return s.keyring().Client(key)
}

// claimGate answers every request but a claim with 403 while the node waits
// to be claimed, since it then takes any client.
func (s *Server) claimGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/claim" && s.unclaimed() {
			fail(w, 403, "not_claimed", "this node has not been claimed: run ghost enrol with --code and the claim code on its console")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// claimOffer says whether the node may be claimed, and gives the salt that
// goes with its code.
func (s *Server) claimOffer(w http.ResponseWriter, r *http.Request) {
	if !s.unclaimed() {
		writeJSON(w, 200, claim.Offer{Claimed: true})
		return
	}
	s.Claim.mu.Lock()
	salt := s.Claim.salt
	s.Claim.mu.Unlock()
	writeJSON(w, 200, claim.Offer{Salt: salt})
}

// takeClaim takes the roots and key list of the first client to prove it read
// the code on the node's console, for the node key it saw. The node takes one
// claim a second, makes a new code after five wrong ones, and once claimed
// refuses any other claim.
func (s *Server) takeClaim(w http.ResponseWriter, r *http.Request) {
	var request claim.Request
	r.Body = http.MaxBytesReader(w, r.Body, maxKeyList)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		fail(w, 400, "claim", "expected a claim")
		return
	}
	if s.Claim == nil || s.Keyring == nil {
		fail(w, 409, "claimed", "this node takes no claim")
		return
	}
	c := s.Claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.Keyring.HasRoots() {
		fail(w, 409, "claimed", "this node has been claimed already")
		return
	}
	now := c.clock()
	if !c.last.IsZero() && now.Sub(c.last) < claimInterval {
		w.Header().Set("Retry-After", "1")
		fail(w, 429, "claim", "this node takes one claim a second")
		return
	}
	c.last = now
	var reply string
	bad := func() {
		c.wrong++
		message := "the claim code is wrong: read it again from the node's console"
		if c.wrong >= maxWrongCodes {
			err = c.renew()
			if err != nil {
				log.Printf("GoHost claim: make a new code: %v", err)
			}
			log.Printf("GoHost claim: %d wrong codes, so the console shows a new one", maxWrongCodes)
			message = "the claim code is wrong, and after five wrong codes the node's console shows a new one"
		}
		fail(w, 403, "claim", message)
	}
	if c.take == nil && !claim.Equal(request.MAC, claim.RequestMAC(c.key, request.Payload)) {
		bad()
		return
	}
	var payload claim.Payload
	err = json.Unmarshal(request.Payload, &payload)
	if err != nil {
		fail(w, 400, "claim", "the claim's payload is not one this node can read")
		return
	}
	// ghost checked the key it reached against the console, so this guards
	// only against a code read from one node's console sent to another.
	if payload.Fingerprint != c.fingerprint {
		fail(w, 403, "claim", "the claim is for another node key: what ghost reached was not this node")
		return
	}
	err = s.allowsClaimer(r, payload)
	if err != nil {
		fail(w, 403, "key_list", err.Error())
		return
	}
	if c.take != nil {
		reply, err = c.take(request)
		if err != nil {
			bad()
			return
		}
	} else {
		reply = claim.ReplyMAC(c.key, request.Payload)
	}
	list, err := s.Keyring.Install(payload.Scopes, payload.Roots, payload.List)
	if err != nil {
		fail(w, 403, "key_list", err.Error())
		return
	}

	c.salt, c.key = nil, nil
	log.Printf("GoHost claim: claimed with the code on the console, and given version %d of the %s key list", list.Version, list.Name)
	writeJSON(w, 200, claim.Result{Name: list.Name, Version: list.Version, MAC: reply})
}

// allowsClaimer returns nil if the key list a claim gives lets the client
// making it enrol, so that it is not shut out of the node it claims.
func (s *Server) allowsClaimer(r *http.Request, payload claim.Payload) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return errors.New("the client presented no deploy key")
	}
	presented, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("the client did not present an Ed25519 key")
	}
	first, err := keys.AcceptFirst(payload.List, payload.Roots, time.Now())
	if err != nil {
		return err
	}
	err = first.Allows(keys.Ed25519Key(presented), keys.ScopeEnrol, "", time.Now())
	if err != nil {
		return errors.New("the key list does not let the key claiming the node enrol, which would shut it out: " + err.Error())
	}
	return nil
}
