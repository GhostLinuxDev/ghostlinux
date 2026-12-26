package keys

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

func edKey(t *testing.T, s Signer) ed25519.PublicKey {
	t.Helper()
	key, ok := s.Public().Ed25519()
	if !ok {
		t.Fatal("not an algEd25519 key")
	}
	return key
}

func TestKeyringBeforeRoots(t *testing.T) {
	image := edSigner("i")
	keyring, err := NewKeyring([]ed25519.PublicKey{edKey(t, image)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keyring.HasRoots() {
		t.Fatal("a new node has roots")
	}
	for _, scope := range OperatorScopes {
		if keyring.Allows(image.Public(), scope, "demo") != nil {
			t.Errorf("the image key may not %s", scope)
		}
	}
	if keyring.Allows(image.Public(), ScopeRoot, "") == nil {
		t.Error("the image key may sign lists")
	}
	if keyring.Allows(edSigner("x").Public(), ScopeDeploy, "demo") == nil || keyring.Client(edKey(t, edSigner("x"))) == nil {
		t.Error("another key is allowed")
	}
	if len(keyring.Keys(ScopeDeploy, "demo")) != 1 || len(keyring.StartKeys("demo")) != 1 || keyring.Client(edKey(t, image)) != nil {
		t.Error("the image key is not used")
	}
}

func TestKeyringWithRoots(t *testing.T) {
	image, root, laptop, ci := edSigner("i"), hybridKey(t, "r"), edSigner("d"), edSigner("c")
	var saved []byte
	keyring, err := NewKeyring([]ed25519.PublicKey{edKey(t, image)}, nil, func(data []byte) error {
		saved = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	keyring.clock = func() time.Time { return now }
	first := firstList(root, laptop)
	first.Keys = append(first.Keys, Entry{Key: ci.Public(), Scopes: []string{ScopeDeploy}, Apps: []string{"demo"}, Expires: now.Add(time.Hour)})

	_, err = keyring.Install(OperatorScopes, []PublicKey{hybridKey(t, "x").Public()}, sign(t, first, root))
	if err == nil || keyring.HasRoots() {
		t.Fatal("installed a list signed by a root not given")
	}
	_, err = keyring.Install([]string{ScopeRoot}, []PublicKey{root.Public()}, sign(t, first, root))
	if err == nil {
		t.Fatal("gave a list the root scope")
	}
	_, err = keyring.Install(OperatorScopes, []PublicKey{root.Public()}, sign(t, first, root))
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !keyring.HasRoots() || keyring.Versions()["operator"] != 1 {
		t.Fatal("no list installed")
	}
	// The image's key is no longer trusted, and the list's keys are.
	if keyring.Allows(image.Public(), ScopeDeploy, "demo") == nil || keyring.Client(edKey(t, image)) == nil {
		t.Fatal("the image's key is still trusted")
	}
	if keyring.Allows(laptop.Public(), ScopeEnrol, "") != nil || keyring.Client(edKey(t, laptop)) != nil {
		t.Fatal("the laptop key is not trusted")
	}
	if keyring.Allows(ci.Public(), ScopeDeploy, "other") == nil || keyring.Allows(ci.Public(), ScopeEnrol, "") == nil {
		t.Fatal("the CI key may do more than deploy demo")
	}
	if len(keyring.Keys(ScopeDeploy, "demo")) != 2 || len(keyring.Keys(ScopeDeploy, "other")) != 1 || len(keyring.Keys(ScopeEnrol, "")) != 1 {
		t.Fatal("Keys gives the wrong keys")
	}
	// A root may connect to nothing.
	_, err = keyring.Install(OperatorScopes, []PublicKey{root.Public()}, sign(t, first, root))
	if err == nil {
		t.Fatal("installed the same list twice")
	}

	// The CI key expires, but releases it deployed still start.
	keyring.clock = func() time.Time { return now.Add(time.Hour) }
	if keyring.Allows(ci.Public(), ScopeDeploy, "demo") == nil || keyring.Client(edKey(t, ci)) == nil {
		t.Fatal("an expired key is trusted")
	}
	if len(keyring.StartKeys("demo")) != 2 {
		t.Fatal("releases by an expired key no longer start")
	}

	// Revocation blocks new connections but preserves restarts.
	second := first
	second.Version = 2
	second.Keys = []Entry{first.Keys[0], first.Keys[2]}
	_, changed, err := keyring.Update(sign(t, second, root))
	if err != nil || !changed {
		t.Fatalf("Update: %v", err)
	}
	if keyring.Client(edKey(t, laptop)) == nil || len(keyring.StartKeys("other")) != 1 {
		t.Fatal("the removed key: wrong trust")
	}
	_, changed, err = keyring.Update(sign(t, second, root))
	if err != nil || changed {
		t.Fatalf("the same version again: %v, %v", changed, err)
	}
	_, _, err = keyring.Update(sign(t, first, root))
	if err == nil {
		t.Fatal("took an older version")
	}
	other := second
	other.Name, other.Version = "project", 3
	_, _, err = keyring.Update(sign(t, other, root))
	if err == nil {
		t.Fatal("updated a list the node does not hold")
	}

	// A node that restarts reads the same keyring from its disk.
	again, err := NewKeyring([]ed25519.PublicKey{edKey(t, image)}, saved, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := again.Roots()
	if len(roots) != 1 || len(roots[0].Roots) != 1 || roots[0].Roots[0] != root.Public().Fingerprint() {
		t.Fatalf("unexpected roots after restart: %+v", roots)
	}
	again.clock = keyring.clock
	if again.Versions()["operator"] != 2 || again.Client(edKey(t, laptop)) == nil || len(again.StartKeys("other")) != 1 {
		t.Fatal("the stored keyring differs")
	}
	damaged := append([]byte(nil), saved...)
	damaged[len(damaged)/2] ^= 1
	_, err = NewKeyring(nil, damaged, nil)
	if err == nil {
		t.Fatal("read a damaged keyring")
	}
}

func TestKeyringKeepsNothingUnsaved(t *testing.T) {
	root, laptop := hybridKey(t, "r"), edSigner("d")
	keyring, err := NewKeyring(nil, nil, func([]byte) error { return errors.New("disk full") })
	if err != nil {
		t.Fatal(err)
	}
	_, err = keyring.Install(OperatorScopes, []PublicKey{root.Public()}, sign(t, firstList(root, laptop), root))
	if err == nil || keyring.HasRoots() {
		t.Fatal("kept a list it could not save")
	}
}
