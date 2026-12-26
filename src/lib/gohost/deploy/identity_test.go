package deploy

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// fakeIdentity records the chains it is asked to install.
type fakeIdentity struct {
	installed []string
	refuse    error
	rekeyed   int
}

func (f *fakeIdentity) Enrolled() bool                 { return len(f.installed) != 0 }
func (f *fakeIdentity) Fingerprint() string            { return "SHA256:test" }
func (f *fakeIdentity) Kind() string                   { return "ecdsa-p256" }
func (f *fakeIdentity) Certificate() *x509.Certificate { return nil }
func (f *fakeIdentity) Request() ([]byte, error)       { return []byte("request"), nil }
func (f *fakeIdentity) Rekey() (string, []byte, error) {
	f.rekeyed++
	return "SHA256:next", []byte("next request"), nil
}
func (f *fakeIdentity) Install(chain []byte) error {
	if f.refuse != nil {
		return f.refuse
	}
	f.installed = append(f.installed, string(chain))
	return nil
}

func TestIdentityAPI(t *testing.T) {
	node := &fakeIdentity{}
	s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Identity: node,
		Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}}
	handler := s.Handler()

	w := call(t, handler, http.MethodGet, "/v1/identity", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"request":"request"`) ||
		!strings.Contains(w.Body.String(), `"fingerprint":"SHA256:test"`) || !strings.Contains(w.Body.String(), `"enrolled":false`) {
		t.Fatalf("identity: %d %s", w.Code, w.Body)
	}

	const chain = "a certificate chain"
	body := func(key ed25519.PrivateKey, statement intent.Certificate, certificate string) string {
		t.Helper()
		signed, err := intent.SignCertificate(key, statement)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(struct {
			Certificate string `json:"certificate"`
			intent.Signed
		}{certificate, signed})
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	valid := func() intent.Certificate {
		return intent.Certificate{App: "demo", SHA256: intent.CertificateHash([]byte(chain)), Nonce: statusNonce(t, s),
			Settings: intent.ConfigHash(nil)}
	}
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	wrongApp, wrongNonce := valid(), valid()
	wrongApp.App = "other"
	wrongNonce.Nonce = strings.Repeat("0", 32)
	// A deploy intent is not a certificate statement.
	asIntent, err := intent.Sign(testKey, intent.Intent{App: "demo", Nonce: statusNonce(t, s)})
	if err != nil {
		t.Fatal(err)
	}
	intentBody, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		intent.Signed
	}{chain, asIntent})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, body string
		want       int
	}{
		{"no statement", `{"certificate":"` + chain + `"}`, http.StatusForbidden},
		{"not JSON", chain, http.StatusBadRequest},
		{"another key", body(other, valid(), chain), http.StatusForbidden},
		{"another app", body(testKey, wrongApp, chain), http.StatusForbidden},
		{"another certificate", body(testKey, valid(), "some other chain"), http.StatusForbidden},
		{"a deploy intent", string(intentBody), http.StatusForbidden},
		{"unknown one-time value", body(testKey, wrongNonce, chain), http.StatusForbidden},
	} {
		w := call(t, handler, http.MethodPut, "/v1/identity", test.body)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", test.name, w.Code, w.Body, test.want)
		}
	}
	if len(node.installed) != 0 {
		t.Fatalf("installed without a valid statement: %q", node.installed)
	}

	request := body(testKey, valid(), chain)
	w = call(t, handler, http.MethodPut, "/v1/identity", request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"settings":"kept"`) || len(node.installed) != 1 || node.installed[0] != chain {
		t.Fatalf("valid statement: %d %s, installed %q", w.Code, w.Body, node.installed)
	}
	// The statement works once.
	w = call(t, handler, http.MethodPut, "/v1/identity", request)
	if w.Code != http.StatusForbidden || len(node.installed) != 1 {
		t.Fatalf("replayed statement: %d %s, installed %q", w.Code, w.Body, node.installed)
	}
	// A certificate the node refuses is reported, and uses up the value.
	node.refuse = errors.New("certificate is not for this node's key")
	w = call(t, handler, http.MethodPut, "/v1/identity", body(testKey, valid(), chain))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not for this node") {
		t.Fatalf("refused certificate: %d %s", w.Code, w.Body)
	}

	// A host with no identity of its own has no identity API.
	plain := (&Server{Root: brokenStore(t, goodRelease+"\n\n")}).Handler()
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		w = call(t, plain, method, "/v1/identity", "{}")
		if w.Code != http.StatusNotFound {
			t.Errorf("%s without an identity: %d", method, w.Code)
		}
	}
}

// TestNodeSettings gives a new node its settings, then changes them.
func TestNodeSettings(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	err := os.Remove(filepath.Join(root, "selection"))
	if err != nil {
		t.Fatal(err)
	}
	node := &fakeIdentity{}
	var configured []settings.Node
	s := &Server{Root: root, Identity: node, Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)},
		Configure: func(node settings.Node) error {
			configured = append(configured, node)
			return nil
		}}
	handler := s.Handler()
	status := readStatus(t, handler)
	if !strings.Contains(status.StartupError, "no settings") {
		t.Fatalf("status of a new node: %+v", status)
	}
	// Nothing can be deployed to a node that does not know its app.
	for method, path := range map[string]string{
		http.MethodPut: "/v1/config", http.MethodPost: "/v1/releases/" + newRelease + "/activate",
	} {
		w := call(t, handler, method, path, signedIntent(t, s, newRelease))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "not_set_up") {
			t.Fatalf("%s %s on a new node: %d %s", method, path, w.Code, w.Body)
		}
	}

	const chain = "a certificate chain"
	encode := func(node settings.Node) []byte {
		t.Helper()
		data, err := node.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// put sends a chain and settings, with a statement for app and signed,
	// and asks for them to be forced past the deploy_from check if force is
	// set.
	force := false
	put := func(app string, sent, signed []byte) *httptest.ResponseRecorder {
		t.Helper()
		statement, err := intent.SignCertificate(testKey, intent.Certificate{App: app,
			SHA256: intent.CertificateHash([]byte(chain)), Nonce: statusNonce(t, s), Settings: intent.ConfigHash(signed)})
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(struct {
			Certificate string `json:"certificate"`
			Settings    []byte `json:"settings,omitempty"`
			Force       bool   `json:"force,omitempty"`
			intent.Signed
		}{chain, sent, force, statement})
		if err != nil {
			t.Fatal(err)
		}
		return call(t, handler, http.MethodPut, "/v1/identity", string(body))
	}
	first := encode(settings.Node{App: "demo", HTTPS: "app.example.com"})
	other := encode(settings.Node{App: "demo", HTTPS: "other.example.com"})

	for _, test := range []struct {
		name         string
		app          string
		sent, signed []byte
		want         int
	}{
		{"no settings", "demo", nil, nil, http.StatusConflict},
		{"settings that were not signed", "demo", first, other, http.StatusForbidden},
		{"a statement for another app", "other", first, first, http.StatusForbidden},
		{"bad settings", "demo", []byte(`{"schema":1,"app":"demo"}`), []byte(`{"schema":1,"app":"demo"}`), http.StatusBadRequest},
	} {
		w := put(test.app, test.sent, test.signed)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", test.name, w.Code, w.Body, test.want)
		}
	}
	if len(node.installed) != 0 || len(configured) != 0 || s.App != "" {
		t.Fatalf("a refused request changed the node: installed %q, configured %+v, app %q", node.installed, configured, s.App)
	}

	w := put("demo", first, first)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"settings":"applied"`) {
		t.Fatalf("first settings: %d %s", w.Code, w.Body)
	}
	if len(configured) != 1 || configured[0].HTTPS != "app.example.com" || s.App != "demo" || len(node.installed) != 1 {
		t.Fatalf("first settings: configured %+v, app %q, installed %q", configured, s.App, node.installed)
	}
	stored, err := settings.Load(filepath.Join(root, SettingsFile))
	if err != nil || stored.HTTPS != "app.example.com" {
		t.Fatalf("stored settings: %+v, %v", stored, err)
	}
	status = readStatus(t, handler)
	if !strings.Contains(status.StartupError, "no release has been deployed") {
		t.Fatalf("status once set up: %+v", status)
	}

	// The same settings again change nothing, and a renewal sends none.
	for want, sent := range map[string][]byte{"unchanged": first, "kept": nil} {
		w = put("demo", sent, sent)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"settings":"`+want+`"`) {
			t.Fatalf("%s settings: %d %s", want, w.Code, w.Body)
		}
	}
	// A change waits for the next restart.
	w = put("demo", other, other)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"settings":"stored"`) || len(configured) != 1 {
		t.Fatalf("changed settings: %d %s, configured %+v", w.Code, w.Body, configured)
	}
	stored, err = settings.Load(filepath.Join(root, SettingsFile))
	if err != nil || stored.HTTPS != "other.example.com" {
		t.Fatalf("stored settings after a change: %+v, %v", stored, err)
	}
	// Settings whose deploy_from leaves out the address they came from,
	// 192.0.2.1 for httptest, are refused unless forced.
	elsewhere := encode(settings.Node{App: "demo", HTTPS: "other.example.com", DeployFrom: []string{"203.0.113.0/24"}})
	w = put("demo", elsewhere, elsewhere)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "deploy_from") {
		t.Fatalf("settings that lock out their sender: %d %s", w.Code, w.Body)
	}
	here := encode(settings.Node{App: "demo", HTTPS: "other.example.com", DeployFrom: []string{"203.0.113.0/24", "192.0.2.1"}})
	w = put("demo", here, here)
	if w.Code != http.StatusOK {
		t.Fatalf("settings that allow their sender: %d %s", w.Code, w.Body)
	}
	force = true
	w = put("demo", elsewhere, elsewhere)
	force = false
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"settings":"stored"`) {
		t.Fatalf("forced settings that lock out their sender: %d %s", w.Code, w.Body)
	}
	// The app is fixed.
	another := encode(settings.Node{App: "other", HTTPS: "app.example.com"})
	w = put("other", another, another)
	if w.Code != http.StatusConflict || s.App != "demo" {
		t.Fatalf("settings for another app: %d %s", w.Code, w.Body)
	}
}

// TestRekeyAPI has an enrolled node make its next key for a client that may
// enrol, and for no other.
func TestRekeyAPI(t *testing.T) {
	node := &fakeIdentity{}
	s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Identity: node,
		Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}}
	handler := s.Handler()

	w := call(t, handler, http.MethodPost, "/v1/identity/rekey", "")
	if w.Code != http.StatusConflict || node.rekeyed != 0 {
		t.Fatalf("rekey before enrolment: %d %s", w.Code, w.Body)
	}
	node.installed = []string{"a chain"}
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPost, "/v1/identity/rekey", nil), other))
	if w.Code != http.StatusForbidden || node.rekeyed != 0 {
		t.Fatalf("rekey by another key: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/identity/rekey", "")
	if w.Code != http.StatusOK || node.rekeyed != 1 || !strings.Contains(w.Body.String(), `"fingerprint":"SHA256:next"`) ||
		!strings.Contains(w.Body.String(), `"request":"next request"`) {
		t.Fatalf("rekey: %d %s", w.Code, w.Body)
	}

	// The status says which key the node is and what kind.
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	if !strings.Contains(w.Body.String(), `"node_key":"SHA256:test"`) || !strings.Contains(w.Body.String(), `"node_key_kind":"ecdsa-p256"`) ||
		!strings.Contains(w.Body.String(), `"certificate_signer":"unknown"`) {
		t.Fatalf("status trust: %s", w.Body)
	}
}
