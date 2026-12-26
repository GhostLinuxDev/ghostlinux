package deploy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// A verifiedIntent is a deploy intent that one of the host's keys signed.
type verifiedIntent struct {
	intent.Intent
	signer Signer
}

// readIntent returns the signed intent in a request. It checks the signature,
// the app and its kind, which do not depend on the host's state.
func (s *Server) readIntent(w http.ResponseWriter, r *http.Request) (verifiedIntent, bool) {
	var request intent.Signed
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil && !errors.Is(err, io.EOF) {
		fail(w, 400, "intent", "expected a signed deploy intent")
		return verifiedIntent{}, false
	}
	signed, err := s.verifyIntent(request)
	if err != nil {
		fail(w, 403, "intent", err.Error())
		return signed, false
	}
	app := s.appName()
	if app == "" {
		failNotSetUp(w)
		return signed, false
	}
	if signed.App != app {
		fail(w, 403, "intent", "deploy intent names another app")
		return signed, false
	}
	if signed.Kind != s.Kind {
		fail(w, 403, "intent", "deploy intent is for another kind of release")
		return signed, false
	}
	return signed, true
}

// checkActivation checks the parts of an intent that only an activation or a
// rollback uses: its health check. A background service has no health path,
// and its timeout is how long it must stay up. A helper never runs, and its
// intent has the same form as a service's.
func (s *Server) checkActivation(w http.ResponseWriter, signed intent.Intent) bool {
	if signed.Remove {
		fail(w, 403, "intent", "deploy intent asks for a removal")
		return false
	}
	duration, err := time.ParseDuration(signed.HealthTimeout)
	if s.Kind != "" {
		if signed.HealthPath != "" || err != nil || duration <= 0 || duration > time.Minute {
			fail(w, 400, "invalid_health", "a background service or a helper has no health path, and a timeout of at most 60s")
			return false
		}
	} else if err != nil || !validHealth(signed.HealthPath, duration) {
		fail(w, 400, "invalid_health", "expected a local health path and timeout of at most 60s")
		return false
	}
	err = apprelease.CheckVolume(s.Kind, signed.Volume)
	if err != nil {
		fail(w, 400, "volume", err.Error())
		return false
	}
	return true
}

// verifyIntent returns the intent, and the key that signed it, if that is one
// of the host's keys.
func (s *Server) verifyIntent(request intent.Signed) (verifiedIntent, error) {
	err := errors.New("this host has no deploy public key")
	for _, key := range s.Keyring.Keys(keys.ScopeDeploy, s.appName()) {
		var signed intent.Intent
		signed, err = request.Verify(key)
		if err == nil {
			signer := keys.Ed25519Key(key)
			return verifiedIntent{signed, Signer{Key: signer.Fingerprint(), Label: s.Keyring.Label(signer)}}, nil
		}
	}
	return verifiedIntent{}, err
}

// newNonce returns a one-time value for the next deploy intent.
func newNonce() string {
	var value [16]byte
	// rand.Read never fails.
	rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

// useNonce reports whether nonce is the value this host last gave out, and
// retires it. The caller holds mu.
func (s *Server) useNonce(nonce string) bool {
	if s.nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(s.nonce)) != 1 {
		return false
	}
	s.nonce = ""
	return true
}
