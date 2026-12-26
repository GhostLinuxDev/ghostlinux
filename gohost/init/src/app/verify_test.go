package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

func TestInstallAuthority(t *testing.T) {
	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := keys.Ed25519Signer(private)
	list, err := keys.SignList(keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Scopes: []string{keys.ScopeRoot}},
		{Key: signer.Public(), Scopes: keys.DeployScopes},
	}}, root)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := keys.NewKeyring(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ring.Install(keys.OperatorScopes, []keys.PublicKey{root.Public()}, list); err != nil {
		t.Fatal(err)
	}
	v, err := release.ParseVersion("2026.12.1")
	if err != nil {
		t.Fatal(err)
	}
	k, i := []byte("kernel"), []byte("image")
	manifest, err := release.SignManifest(release.Manifest{Version: v, Ghost: "v0.1.0", Files: []release.File{
		{Name: "bzImage", SHA256: release.HashFile(k), Size: int64(len(k))},
		{Name: "initramfs-node.cpio.gz", SHA256: release.HashFile(i), Size: int64(len(i))},
	}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	a := authority{ring: ring, nonce: "challenge"}
	q := ipc.Request{Op: ipc.OpInstall, Manifest: manifest}
	if _, err := a.checkPair(q, k, i); err == nil {
		t.Fatal("took a manifest without authorization")
	}
	q.Signed, err = intent.SignSystem(private, intent.System{Nonce: a.nonce, Component: intent.ComponentRelease, SHA256: release.HashFile(manifest), Size: int64(len(manifest))})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.checkPair(q, k, i); err != nil || got != v {
		t.Fatal(got, err)
	}
	if _, err := a.checkPair(q, k, i); err == nil {
		t.Fatal("replayed manual authorization")
	}
	q = ipc.Request{Name: "stable", Manifest: manifest}
	if _, err := a.checkPair(q, k, i); err == nil {
		t.Fatal("accepted an unknown channel")
	}
	a.Channels = map[string]release.Channel{"stable": {Channel: "stable", Version: v, Revision: 1, Manifest: release.HashFile(manifest)}}
	if _, err := a.checkPair(q, []byte("change"), i); err == nil {
		t.Fatal("accepted a different kernel")
	}
	if _, err := a.checkPair(q, k, []byte("other")); err == nil {
		t.Fatal("accepted a different initramfs")
	}
	if _, err := a.checkPair(q, k, i); err != nil {
		t.Fatal(err)
	}
	a.Version = v
	if _, err := a.checkPair(q, k, i); err == nil {
		t.Fatal("accepted a stale version")
	}
}
