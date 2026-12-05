package deploy

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func TestParseKeys(t *testing.T) {
	first := hex.EncodeToString(testKey.Public().(ed25519.PublicKey))
	second := strings.Repeat("ab", ed25519.PublicKeySize)
	for _, test := range []struct {
		name, data string
		want       int
	}{
		{"one key", first + "\n", 1},
		{"two keys", first + "\n\n" + second + "\n", 2},
		{"no key", "\n", 0},
		{"short key", first[:10] + "\n", 0},
		{"one bad key", first + "\nnot a key\n", 0},
	} {
		keys, err := ParseKeys([]byte(test.data))
		if len(keys) != test.want || (err == nil) != (test.want > 0) {
			t.Errorf("%s: %d keys, %v", test.name, len(keys), err)
		}
	}
}

// An image can carry the next deploy key beside the current one.
func TestEitherKeySigns(t *testing.T) {
	next := ed25519.NewKeyFromSeed([]byte(strings.Repeat("n", ed25519.SeedSize)))
	stranger := ed25519.NewKeyFromSeed([]byte(strings.Repeat("s", ed25519.SeedSize)))
	s := &Server{Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey), next.Public().(ed25519.PublicKey)}}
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
	_, err = (&Server{}).verifyIntent(signed)
	if err == nil {
		t.Error("a host with no keys accepted an intent")
	}
}

func TestOneUploadAtATime(t *testing.T) {
	s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo"}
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
