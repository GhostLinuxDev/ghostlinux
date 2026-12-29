package main

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

func TestChooseRelease(t *testing.T) {
	const tags = "r2026.12.9\nr2026.12.10\nr2026.11.42\nr2026.12.11-rc\n"
	for _, test := range []struct{ requested, want string }{
		{"", "r2026.12.10"},
		{"r2026.12.9", "r2026.12.9"},
		{"r2026.12.8", ""},
		{"r2026.12.11-rc", ""},
		{"main", ""},
	} {
		got, err := chooseRelease(tags, test.requested)
		if got != test.want || (err != nil) != (test.want == "") {
			t.Fatalf("tag %q: got %q, %v; want %q", test.requested, got, err, test.want)
		}
	}
	if _, err := chooseRelease("", ""); err == nil {
		t.Fatal("accepted a checkout without release tags")
	}
}

func TestReleaseDisk(t *testing.T) {
	const tag = "r2026.12.13"
	const name = "gohost-linux-7.4.img"
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := keys.NewKeyring([]ed25519.PublicKey{pub}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	disk := []byte("disk")
	sign := func(key ed25519.PrivateKey, version, filename string) []byte {
		t.Helper()
		v, err := release.ParseVersion(version)
		if err != nil {
			t.Fatal(err)
		}
		data, err := release.SignManifest(release.Manifest{Version: v, Ghost: "v0.4.0", Files: []release.File{
			{Name: filename, Size: int64(len(disk)), SHA256: release.HashFile(disk)},
		}}, keys.Ed25519Signer(key))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	good := sign(private, "2026.12.13", name)
	for _, tc := range []struct {
		label           string
		manifest, image []byte
	}{
		{"valid", good, disk},
		{"untrusted", sign(other, "2026.12.13", name), disk},
		{"wrong tag", sign(private, "2026.12.12", name), disk},
		{"private disk", sign(private, "2026.12.13", "gohost-linux-7.4-keys.img"), disk},
		{"corrupt disk", good, []byte("bad!")},
		{"oversized disk", good, []byte("disk!")},
	} {
		t.Run(tc.label, func(t *testing.T) {
			cache := filepath.Join(t.TempDir(), tag)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + tag + "/manifest.json":
					w.Write(tc.manifest)
				case "/" + tag + "/" + name:
					w.Write(tc.image)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			path, err := releaseDisk(t.Context(), server.URL, tag, cache, ring)
			server.Close()
			if tc.label != "valid" {
				if err == nil {
					t.Fatal("accepted invalid release")
				}
				if _, err := os.Stat(cache); !os.IsNotExist(err) {
					t.Fatal("cached invalid release")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := releaseDisk(t.Context(), server.URL, tag, cache, ring); err != nil || got != path {
				t.Fatalf("offline cache %q: %v", got, err)
			}
			if err := os.WriteFile(path, []byte("bad!"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := releaseDisk(t.Context(), server.URL, tag, cache, ring); err == nil {
				t.Fatal("accepted modified cache")
			}
		})
	}
}
