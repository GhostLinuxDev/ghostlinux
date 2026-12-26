package deploy

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

var testPublic = testKey.Public().(ed25519.PublicKey)

func testKeyring(t testing.TB, public ...ed25519.PublicKey) *keys.Keyring {
	t.Helper()
	ring, err := keys.NewKeyring(public, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// An image can carry the next deploy key beside the current one.
func TestEitherKeySigns(t *testing.T) {
	next := ed25519.NewKeyFromSeed([]byte(strings.Repeat("n", ed25519.SeedSize)))
	stranger := ed25519.NewKeyFromSeed([]byte(strings.Repeat("s", ed25519.SeedSize)))
	s := &Server{Keyring: testKeyring(t, testPublic, next.Public().(ed25519.PublicKey))}
	manifest := []byte("{}")
	for name, key := range map[string]ed25519.PrivateKey{"current": testKey, "next": next} {
		signed, err := intent.Sign(key, intent.Intent{App: "demo"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.verifyIntent(signed)
		if err != nil || !s.signedBy(manifest, ed25519.Sign(key, manifest)) {
			t.Errorf("%s key was refused: %v", name, err)
		}
	}
	signed, err := intent.Sign(stranger, intent.Intent{App: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.verifyIntent(signed)
	if err == nil || s.signedBy(manifest, ed25519.Sign(stranger, manifest)) {
		t.Error("a key the host does not carry was accepted")
	}
	_, err = (&Server{Keyring: testKeyring(t)}).verifyIntent(signed)
	if err == nil {
		t.Error("a host with no keys accepted an intent")
	}
}

func TestMissingKeyring(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if s.AllowClient(testPublic) == nil {
		t.Fatal("accepted a client without a keyring")
	}
	for _, node := range []*Server{s, {Keyring: testKeyring(t, testPublic), Services: &Services{}}} {
		w := call(t, node.Handler(), http.MethodGet, "/v1/status", "")
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status without a keyring: %d", w.Code)
		}
	}
}

func TestOneUploadAtATime(t *testing.T) {
	s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Keyring: testKeyring(t)}
	handler := s.Handler()
	uploading.Lock()
	w := call(t, handler, http.MethodPut, "/v1/releases/"+newRelease, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "upload_busy") {
		t.Fatalf("upload during another: %d %s", w.Code, w.Body)
	}
	uploading.Unlock()
	w = call(t, handler, http.MethodPut, "/v1/releases/"+newRelease, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("upload after another finished: %d %s", w.Code, w.Body)
	}
}

// An activation is told which key signed for it, and what the node's key list
// calls that key.
func TestActivationNamesTheSigner(t *testing.T) {
	root := testRoot(t)
	key := keys.Ed25519Key(testPublic)
	listed := testKeyring(t)
	list := keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}},
		{Key: key, Label: "laptop", Scopes: keys.DeployScopes}}}
	_, err := listed.Install(keys.OperatorScopes, []keys.PublicKey{root.Public()}, signList(t, list, root))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		keyring *keys.Keyring
		want    Signer
	}{
		{"a key in a list", listed, Signer{Key: key.Fingerprint(), Label: "laptop"}},
		{"a key the image carries", testKeyring(t, testPublic), Signer{Key: key.Fingerprint()}},
	} {
		var got []Signer
		s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Keyring: test.keyring,
			Activate: func(_, _ string, _ time.Duration, signer Signer, persist func() error) error {
				got = append(got, signer)
				return persist()
			}}
		handler := s.Handler()
		for path, release := range map[string]string{"/v1/releases/" + newRelease + "/activate": newRelease, "/v1/rollback": newRelease} {
			got = nil
			s.mu.Lock()
			s.running = goodRelease
			s.mu.Unlock()
			w := call(t, handler, http.MethodPost, path, signedIntent(t, s, release))
			if w.Code != http.StatusAccepted {
				t.Fatalf("%s, %s: %d %s", test.name, path, w.Code, w.Body)
			}
			settled(t, handler)
			if len(got) != 1 || got[0] != test.want {
				t.Errorf("%s, %s: signers %+v, want %+v", test.name, path, got, test.want)
			}
		}
	}
}
