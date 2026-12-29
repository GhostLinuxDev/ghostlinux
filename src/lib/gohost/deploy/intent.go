package deploy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// An empty signed request fails signature verification with 403.
func readSigned(w http.ResponseWriter, r *http.Request, dst *intent.Signed) bool {
	err := readJSON(w, r, 4096, dst)
	return err == nil || errors.Is(err, io.EOF)
}

// A verifiedIntent is a deploy intent that one of the host's keys signed.
type verifiedIntent struct {
	intent.Intent
	signer Signer
}

// Verify the signature, app and kind independently of host state.
func (s *Server) readIntent(w http.ResponseWriter, r *http.Request) (verifiedIntent, bool) {
	var request intent.Signed
	if !readSigned(w, r, &request) {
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

// Services use the timeout as a settling period without a path. Helpers use the
// same intent format. A zero duration means the request was rejected.
func (s *Server) checkActivation(w http.ResponseWriter, signed intent.Intent) time.Duration {
	duration, err := time.ParseDuration(signed.HealthTimeout)
	if s.Kind != "" {
		if signed.HealthPath != "" || err != nil || duration <= 0 || duration > time.Minute {
			fail(w, 400, "invalid_health", "a background service or a helper has no health path, and a timeout of at most 60s")
			return 0
		}
	} else if err != nil || !validHealth(signed.HealthPath, duration) {
		fail(w, 400, "invalid_health", "expected a local health path and timeout of at most 60s")
		return 0
	}
	err = apprelease.CheckVolume(s.Kind, signed.Volume)
	if err != nil {
		fail(w, 400, "volume", err.Error())
		return 0
	}
	return duration
}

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

var errNonce = errors.New("deploy intent was not signed for this host's current one-time value; read the status and sign again")

// Consume the current nonce on a match. Caller holds mu.
func (s *Server) useNonce(nonce string) bool {
	if s.nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(s.nonce)) != 1 {
		return false
	}
	s.nonce = ""
	return true
}
