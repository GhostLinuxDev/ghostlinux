package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storedRelease publishes a release signed by key through the same code an
// upload uses, and returns its ID.
func storedRelease(t *testing.T, root, app string, key ed25519.PrivateKey, binary []byte) string {
	t.Helper()
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	manifest := []byte(fmt.Sprintf(`{"schema":1,"app":%q,"sha256":%q,"size":%d}`, app, id, len(binary)))
	err := os.MkdirAll(filepath.Join(root, "releases"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Root: root, App: "demo"}
	publish(t, s, id, map[string][]byte{"app": binary, "manifest": manifest, "signature": ed25519.Sign(key, manifest)})
	return id
}

// publish stages a release's files as an upload does, the executable first,
// and publishes them as the release id.
func publish(t *testing.T, s *Server, id string, files map[string][]byte) {
	t.Helper()
	dir, err := s.stageRelease()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	err = os.WriteFile(filepath.Join(dir, "app"), files["app"], 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = s.publishRelease(id, dir, files)
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRelease(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{App: "app", Keyring: testKeyring(t, public)}
	binary := []byte("the release")

	tests := []struct {
		name string
		// damage changes a stored release. A nil damage leaves it as uploaded.
		damage func(t *testing.T, dir string)
		trust  Trust
		signer ed25519.PrivateKey
		want   string
	}{
		{name: "as uploaded", trust: trust, signer: key},
		{name: "changed executable", trust: trust, signer: key, want: "does not match its signed hash",
			damage: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "app"), []byte("the releasf"))
			}},
		{name: "longer executable", trust: trust, signer: key, want: "does not match its signed hash",
			damage: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "app"), []byte("the release and more"))
			}},
		{name: "changed manifest", trust: trust, signer: key, want: "signature could not be verified",
			damage: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "manifest.json"), []byte(`{"schema":1,"app":"app"}`))
			}},
		{name: "missing signature", trust: trust, signer: key, want: "release signature",
			damage: func(t *testing.T, dir string) {
				err := os.Remove(filepath.Join(dir, "manifest.sig"))
				if err != nil {
					t.Fatal(err)
				}
			}},
		{name: "missing executable", trust: trust, signer: key, want: "release executable",
			damage: func(t *testing.T, dir string) {
				err := os.Remove(filepath.Join(dir, "app"))
				if err != nil {
					t.Fatal(err)
				}
			}},
		{name: "signed by another key", trust: trust, signer: otherKey, want: "signature could not be verified"},
		{name: "signed for another app", trust: Trust{App: "shop", Keyring: trust.Keyring}, signer: key,
			want: "does not match the app"},
		{name: "missing keyring", trust: Trust{App: "app"}, signer: key, want: "signature could not be verified"},
		{name: "host with no keys", trust: Trust{App: "app", Keyring: testKeyring(t)}, signer: key, want: "signature could not be verified"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			id := storedRelease(t, root, "app", test.signer, binary)
			if test.damage != nil {
				test.damage(t, filepath.Join(root, "releases", id))
			}
			err := test.trust.Verify(root, id)
			check(t, err, test.want)
		})
	}
}

// A release stored under another release's ID must not start, though its own
// manifest and signature are good.
func TestVerifyReleaseUnderAnotherID(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{App: "app", Keyring: testKeyring(t, public)}
	root := t.TempDir()
	id := storedRelease(t, root, "app", key, []byte("the release"))
	other := strings.Repeat("c", 64)
	err = os.Rename(filepath.Join(root, "releases", id), filepath.Join(root, "releases", other))
	if err != nil {
		t.Fatal(err)
	}
	check(t, trust.Verify(root, other), "does not match the app, its kind or the release ID")
	check(t, trust.Verify(root, "../"+id), "invalid release ID")
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	err := os.WriteFile(path, data, 0755)
	if err != nil {
		t.Fatal(err)
	}
}

// check fails unless err contains want, or is nil when want is empty.
func check(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
}
