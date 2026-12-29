package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// testKey signs the deploy intents in these tests.
var testKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

// statusNonce returns the one-time value in the host's status.
func statusNonce(t *testing.T, s *Server) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.status(&s.Store, w, nil)
	var status struct {
		Nonce string `json:"nonce"`
	}
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Nonce == "" {
		t.Fatalf("status has no one-time value: %d %s", w.Code, w.Body)
	}
	return status.Nonce
}

// signedBody returns a request body carrying the intent, signed by key.
func signedBody(t *testing.T, key ed25519.PrivateKey, request intent.Intent) string {
	t.Helper()
	signed, err := intent.Sign(key, request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func signedIntent(t *testing.T, s *Server, release string) string {
	t.Helper()
	nonce := statusNonce(t, s)
	s.mu.Lock()
	config, err := s.candidateConfigHash()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return signedBody(t, testKey, intent.Intent{App: s.App, Release: release, Config: config, Nonce: nonce,
		HealthPath: "/health", HealthTimeout: "1s"})
}

func TestActivationRequiresIntent(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	var activated []string
	s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, testPublic),
		Activate: func(id, path string, _ time.Duration, _ Signer, persist func() error) error {
			activated = append(activated, id+" "+path)
			return persist()
		}}
	handler := s.Handler()
	activatePath := "/v1/releases/" + newRelease + "/activate"
	empty := intent.ConfigHash(nil)
	valid := func() intent.Intent {
		return intent.Intent{App: "demo", Release: newRelease, Config: empty, Nonce: statusNonce(t, s),
			HealthPath: "/ready", HealthTimeout: "2s"}
	}
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))

	wrongApp, wrongRelease, wrongConfig, wrongNonce, slowCheck := valid(), valid(), valid(), valid(), valid()
	wrongApp.App = "other"
	wrongRelease.Release = goodRelease
	traversal := valid()
	traversal.Release = "../other"
	wrongConfig.Config = intent.ConfigHash([]byte("KEY=1\n"))
	wrongNonce.Nonce = strings.Repeat("0", 32)
	slowCheck.HealthTimeout = "2m"
	for _, test := range []struct {
		name, path, body string
		want             int
	}{
		{"no intent", activatePath, `{"path":"/health","timeout":"1s"}`, http.StatusForbidden},
		{"no body", activatePath, "", http.StatusForbidden},
		{"another key", activatePath, signedBody(t, other, valid()), http.StatusForbidden},
		{"another app", activatePath, signedBody(t, testKey, wrongApp), http.StatusForbidden},
		{"another release", activatePath, signedBody(t, testKey, wrongRelease), http.StatusForbidden},
		{"path in intent", activatePath, signedBody(t, testKey, traversal), http.StatusForbidden},
		{"matching path in URL and intent", "/v1/releases/..%2Fother/activate", signedBody(t, testKey, traversal), http.StatusBadRequest},
		{"unknown one-time value", activatePath, signedBody(t, testKey, wrongNonce), http.StatusForbidden},
		{"slow health check", activatePath, signedBody(t, testKey, slowCheck), http.StatusBadRequest},
		{"another config", activatePath, signedBody(t, testKey, wrongConfig), http.StatusForbidden},
	} {
		w := call(t, handler, http.MethodPost, test.path, test.body)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", test.name, w.Code, w.Body, test.want)
		}
	}
	if len(activated) != 0 {
		t.Fatalf("activated without a valid intent: %q", activated)
	}

	// A config staged after signing is not the one the intent names.
	body := signedBody(t, testKey, valid())
	call(t, handler, http.MethodPut, "/v1/config", "KEY=1\n")
	w := call(t, handler, http.MethodPost, activatePath, body)
	if w.Code != http.StatusForbidden || len(activated) != 0 {
		t.Fatalf("config changed after signing: %d %s, activated %q", w.Code, w.Body, activated)
	}
	// The refused intent used up its one-time value.
	if strings.Contains(body, statusNonce(t, s)) {
		t.Fatal("a one-time value survived a refused intent")
	}

	// A valid intent activates the release with the health check it names.
	request := valid()
	request.Config = intent.ConfigHash([]byte("KEY=1\n"))
	body = signedBody(t, testKey, request)
	w = call(t, handler, http.MethodPost, activatePath, body)
	if w.Code != http.StatusAccepted {
		t.Fatalf("valid intent: %d %s", w.Code, w.Body)
	}
	status := settled(t, handler)
	if status.Current != newRelease || len(activated) != 1 || activated[0] != newRelease+" /ready" {
		t.Fatalf("after a valid intent: %+v, activated %q", status, activated)
	}

	// Replaying the accepted intent must fail even for the running release.
	w = call(t, handler, http.MethodPost, activatePath, body)
	if w.Code != http.StatusForbidden || len(activated) != 1 {
		t.Fatalf("replayed intent: %d %s, activated %q", w.Code, w.Body, activated)
	}
}
