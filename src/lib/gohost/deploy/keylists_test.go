package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func testRoot(t *testing.T) *keys.HybridKey {
	t.Helper()
	root, err := keys.NewHybridKey([]byte(strings.Repeat("r", keys.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func signList(t *testing.T, list keys.List, root keys.Signer) keys.Envelope {
	t.Helper()
	envelope, err := keys.SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func putKeys(t *testing.T, handler http.Handler, client ed25519.PrivateKey, request keyListRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPut, "/v1/keys", strings.NewReader(string(body))), client))
	return w
}

func TestKeyLists(t *testing.T) {
	root := testRoot(t)
	image := testKey
	ci := ed25519.NewKeyFromSeed([]byte(strings.Repeat("c", ed25519.SeedSize)))
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("o", ed25519.SeedSize)))
	keyring, err := keys.NewKeyring([]ed25519.PublicKey{image.Public().(ed25519.PublicKey)}, nil, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: Store{Root: t.TempDir(), App: "demo", Keyring: keyring}}
	handler := s.Handler()
	rootEntry := keys.Entry{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}}
	ciEntry := keys.Entry{Key: keys.Ed25519Key(ci.Public().(ed25519.PublicKey)), Label: "ci", Scopes: []string{keys.ScopeDeploy}, Apps: []string{"demo"}}
	imageEntry := keys.Entry{Key: keys.Ed25519Key(image.Public().(ed25519.PublicKey)), Label: "laptop", Scopes: keys.DeployScopes}

	// A list that would shut out the key giving it is refused.
	shutOut := keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{rootEntry, ciEntry}}
	w := putKeys(t, handler, image, keyListRequest{List: signList(t, shutOut, root), Roots: []keys.PublicKey{root.Public()}, Scopes: keys.OperatorScopes})
	if w.Code != 403 || keyring.HasRoots() {
		t.Fatalf("a list without the enrolling key: %d %s", w.Code, w.Body)
	}
	first := keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{rootEntry, imageEntry, ciEntry}}
	w = putKeys(t, handler, ci, keyListRequest{List: signList(t, first, root), Roots: []keys.PublicKey{root.Public()}, Scopes: keys.OperatorScopes})
	if w.Code != 403 {
		t.Fatalf("roots given by a key the image does not carry: %d %s", w.Code, w.Body)
	}
	w = putKeys(t, handler, image, keyListRequest{List: signList(t, first, root), Roots: []keys.PublicKey{root.Public()}, Scopes: keys.OperatorScopes})
	if w.Code != 200 || !keyring.HasRoots() {
		t.Fatalf("giving roots: %d %s", w.Code, w.Body)
	}
	if got := readStatus(t, handler).KeyLists["operator"]; got != 1 {
		t.Fatalf("operator list version in status: %d, want 1", got)
	}
	w = call(t, handler, http.MethodGet, "/v1/keys", "")
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPut {
		t.Fatalf("GET /v1/keys: %d, Allow %q", w.Code, w.Header().Get("Allow"))
	}
	// Once given, roots cannot be given again.
	w = putKeys(t, handler, image, keyListRequest{List: signList(t, first, root), Roots: []keys.PublicKey{root.Public()}, Scopes: keys.OperatorScopes})
	if w.Code != 403 {
		t.Fatalf("roots given twice: %d", w.Code)
	}

	// CI may set config for its app, but not restart the node or enrol.
	w = call(t, handler, http.MethodPut, "/v1/config", "KEY=1\n")
	if w.Code != 200 {
		t.Fatalf("config from the laptop key: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPut, "/v1/config", strings.NewReader("KEY=2\n")), ci))
	if w.Code != 200 {
		t.Fatalf("config from CI: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPut, "/v1/config", strings.NewReader("KEY=3\n")), other))
	if w.Code != 403 {
		t.Fatalf("config from a key in no list: %d", w.Code)
	}
	if len(s.Keyring.Keys(keys.ScopeDeploy, "")) != 1 || len(s.Keyring.Keys(keys.ScopeEnrol, "")) != 1 || len(s.Keyring.Keys(keys.ScopeDeploy, "demo")) != 2 {
		t.Fatal("the CI key may sign more than deploys of demo")
	}
	certificate, err := intent.SignCertificate(ci, intent.Certificate{App: "demo", SHA256: strings.Repeat("a", 64), Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.verifyCertificate(certificate)
	if err == nil {
		t.Fatal("the CI key signed a node certificate")
	}

	// Version 2 drops the laptop key, and needs no client that may enrol.
	second := first
	second.Version = 2
	second.Keys = []keys.Entry{rootEntry, ciEntry}
	w = putKeys(t, handler, ci, keyListRequest{List: signList(t, second, root)})
	if w.Code != 200 || readStatus(t, handler).KeyLists["operator"] != 2 {
		t.Fatalf("version 2: %d %s", w.Code, w.Body)
	}
	w = putKeys(t, handler, ci, keyListRequest{List: signList(t, first, root)})
	if w.Code != 403 {
		t.Fatalf("version 1 again: %d", w.Code)
	}
	w = call(t, handler, http.MethodPut, "/v1/config", "KEY=4\n")
	if w.Code != 403 {
		t.Fatalf("config from the removed key: %d", w.Code)
	}
	// Releases the removed key signed still start.
	if len(keyring.StartKeys("demo")) != 2 {
		t.Fatal("releases by the removed key no longer start")
	}
}
