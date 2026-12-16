package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func hybridKey(t *testing.T, letter string) *HybridKey {
	t.Helper()
	key, err := NewHybridKey([]byte(strings.Repeat(letter, SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func edSigner(letter string) Signer {
	return Ed25519Signer(ed25519.NewKeyFromSeed([]byte(strings.Repeat(letter, ed25519.SeedSize))))
}

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestHybridKeyComesFromItsSeed(t *testing.T) {
	a, b := hybridKey(t, "r"), hybridKey(t, "r")
	if !a.Public().Equal(b.Public()) {
		t.Fatal("one seed made two keys")
	}
	if hybridKey(t, "s").Public().Equal(a.Public()) {
		t.Fatal("two seeds made one key")
	}
	if !bytes.Equal(a.Seed(), []byte(strings.Repeat("r", SeedSize))) {
		t.Fatal("Seed does not return the seed")
	}
	_, err := NewHybridKey([]byte("short"))
	if err == nil {
		t.Fatal("NewHybridKey took a short seed")
	}
}

func TestHybridSignatureNeedsBothHalves(t *testing.T) {
	key := hybridKey(t, "r")
	message := []byte("message")
	signature, err := key.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	err = public.Verify(message, signature)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if public.Verify([]byte("other"), signature) == nil {
		t.Fatal("verified another message")
	}
	split := len(signature) - ed25519.SignatureSize
	for name, index := range map[string]int{"ML-DSA": 0, "algEd25519": split} {
		damaged := bytes.Clone(signature)
		damaged[index] ^= 1
		if public.Verify(message, damaged) == nil {
			t.Errorf("verified with the %s half damaged", name)
		}
	}
	// Each half alone, or the other key's half, is not enough.
	if public.Verify(message, signature[:split]) == nil || public.Verify(message, signature[split:]) == nil {
		t.Error("verified half a signature")
	}
	other, err := hybridKey(t, "s").Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	mixed := append(bytes.Clone(signature[:split]), other[split:]...)
	if public.Verify(message, mixed) == nil {
		t.Error("verified with another key's algEd25519 half")
	}
}

func TestPublicKeyText(t *testing.T) {
	for _, key := range []PublicKey{hybridKey(t, "r").Public(), edSigner("d").Public()} {
		text := key.String()
		if !strings.HasPrefix(text, key.Algorithm()+":") {
			t.Fatalf("%s does not name its algorithm", text)
		}
		parsed, err := ParsePublicKey(text)
		if err != nil || !parsed.Equal(key) {
			t.Fatalf("ParsePublicKey(%s...): %v", text[:20], err)
		}
		sum := sha256.Sum256([]byte(text))
		if key.Fingerprint() != "sha256:"+hex.EncodeToString(sum[:]) {
			t.Fatalf("Fingerprint: %s", key.Fingerprint())
		}
	}
	ed := edSigner("d").Public()
	bare := strings.TrimPrefix(ed.String(), "ed25519:")
	for _, text := range []string{
		bare,
		"rsa:" + bare,
		"ed25519:" + bare[2:],
		algMLDSA65Ed25519 + ":" + bare,
		"ed25519:zz",
	} {
		_, err := ParsePublicKey(text)
		if err == nil {
			t.Errorf("ParsePublicKey(%q) took it", text)
		}
	}
	if (PublicKey{}).Verify([]byte("m"), nil) == nil {
		t.Error("the zero key verified")
	}
}

func TestEnvelopePrefixes(t *testing.T) {
	signer := edSigner("d")
	envelope, err := Seal(ReleasePrefix, []byte("payload"), signer)
	if err != nil {
		t.Fatal(err)
	}
	trustAll := func(PublicKey) error { return nil }
	payload, err := envelope.Open(ReleasePrefix, trustAll)
	if err != nil || string(payload) != "payload" {
		t.Fatalf("Open: %q, %v", payload, err)
	}
	_, err = envelope.Open(ChannelPrefix, trustAll)
	if err == nil {
		t.Fatal("a release was opened as a channel")
	}
	refused := func(PublicKey) error { return errNotTrusted }
	_, err = envelope.Open(ReleasePrefix, refused)
	if err != errNotTrusted {
		t.Fatalf("Open with an untrusted key: %v", err)
	}
	// The key named must be the one that signed.
	envelope.Key = edSigner("e").Public()
	_, err = envelope.Open(ReleasePrefix, trustAll)
	if err == nil {
		t.Fatal("opened under a key that did not sign")
	}
	// An envelope is JSON with its key as text.
	envelope, err = Seal(keyListPrefix, []byte("x"), signer)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil || !strings.Contains(string(data), `"key":"ed25519:`) {
		t.Fatalf("json: %s, %v", data, err)
	}
	var read Envelope
	err = json.Unmarshal(data, &read)
	if err != nil || !read.Key.Equal(envelope.Key) {
		t.Fatalf("read back: %v", err)
	}
}

type testError string

func (e testError) Error() string { return string(e) }

const errNotTrusted = testError("not trusted")

func firstList(root *HybridKey, deploy Signer) List {
	return List{Name: "operator", Version: 1, Keys: []Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{ScopeRoot}},
		{Key: deploy.Public(), Label: "laptop", Scopes: DeployScopes},
	}}
}

func sign(t *testing.T, list List, root Signer) Envelope {
	t.Helper()
	envelope, err := SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestValidate(t *testing.T) {
	root, deploy := hybridKey(t, "r"), edSigner("d")
	for _, test := range []struct {
		name   string
		change func(*List)
	}{
		{"no name", func(l *List) { l.Name = "" }},
		{"no version", func(l *List) { l.Version = 0 }},
		{"no root", func(l *List) { l.Keys = l.Keys[1:] }},
		{"a key twice", func(l *List) { l.Keys = append(l.Keys, l.Keys[1]) }},
		{"no scope", func(l *List) { l.Keys[1].Scopes = nil }},
		{"unknown scope", func(l *List) { l.Keys[1].Scopes = []string{"everything"} }},
		{"scope twice", func(l *List) { l.Keys[1].Scopes = []string{ScopeDeploy, ScopeDeploy} }},
		{"root with another scope", func(l *List) { l.Keys[0].Scopes = []string{ScopeRoot, ScopeDeploy} }},
		{"algEd25519 root", func(l *List) { l.Keys[1].Scopes = []string{ScopeRoot} }},
		{"apps with no deploy", func(l *List) { l.Keys[1].Scopes, l.Keys[1].Apps = []string{ScopeEnrol}, []string{"demo"} }},
	} {
		list := firstList(root, deploy)
		test.change(&list)
		if list.Validate() == nil {
			t.Errorf("%s: valid", test.name)
		}
	}
	list := firstList(root, deploy)
	err := list.Validate()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAllows(t *testing.T) {
	root, laptop, ci := hybridKey(t, "r"), edSigner("d"), edSigner("c")
	list := firstList(root, laptop)
	list.Keys = append(list.Keys, Entry{Key: ci.Public(), Label: "ci", Scopes: []string{ScopeDeploy}, Apps: []string{"demo"}, Expires: now.Add(time.Hour)})
	allowed := []struct {
		key   PublicKey
		scope string
		app   string
	}{
		{laptop.Public(), ScopeDeploy, "anything"},
		{laptop.Public(), ScopeEnrol, ""},
		{ci.Public(), ScopeDeploy, "demo"},
		{root.Public(), ScopeRoot, ""},
	}
	for _, test := range allowed {
		err := list.Allows(test.key, test.scope, test.app, now)
		if err != nil {
			t.Errorf("Allows(%s, %s): %v", test.scope, test.app, err)
		}
	}
	refused := []struct {
		name  string
		key   PublicKey
		scope string
		app   string
		at    time.Time
	}{
		{"a key not in the list", edSigner("x").Public(), ScopeDeploy, "demo", now},
		{"a root deploying", root.Public(), ScopeDeploy, "demo", now},
		{"a deploy key signing a list", laptop.Public(), ScopeRoot, "", now},
		{"CI deploying another app", ci.Public(), ScopeDeploy, "other", now},
		{"CI enrolling", ci.Public(), ScopeEnrol, "", now},
		{"CI past expiry", ci.Public(), ScopeDeploy, "demo", now.Add(time.Hour)},
	}
	for _, test := range refused {
		if list.Allows(test.key, test.scope, test.app, test.at) == nil {
			t.Errorf("allowed %s", test.name)
		}
	}
}

func TestKeyListsOnlyMoveForward(t *testing.T) {
	root, laptop := hybridKey(t, "r"), edSigner("d")
	first := firstList(root, laptop)
	current, err := AcceptFirst(sign(t, first, root), []PublicKey{root.Public()}, now)
	if err != nil {
		t.Fatalf("AcceptFirst: %v", err)
	}

	// The root rolls the deploy key: version 2 adds the new key.
	newLaptop := edSigner("n")
	second := first
	second.Version = 2
	second.Keys = append(cloneEntries(first.Keys), Entry{Key: newLaptop.Public(), Label: "new laptop", Scopes: DeployScopes})
	next, err := current.Accept(sign(t, second, root), now)
	if err != nil {
		t.Fatalf("Accept version 2: %v", err)
	}
	if next.Allows(newLaptop.Public(), ScopeDeploy, "demo", now) != nil || next.Allows(laptop.Public(), ScopeDeploy, "demo", now) != nil {
		t.Fatal("version 2 does not allow both deploy keys")
	}

	// Version 3 removes the old key, and an older version is then refused.
	third := second
	third.Version = 3
	third.Keys = []Entry{second.Keys[0], second.Keys[2]}
	latest, err := next.Accept(sign(t, third, root), now)
	if err != nil {
		t.Fatalf("Accept version 3: %v", err)
	}
	if latest.Allows(laptop.Public(), ScopeDeploy, "demo", now) == nil {
		t.Fatal("the removed key is still allowed")
	}
	for _, old := range []List{first, second, third} {
		_, err = latest.Accept(sign(t, old, root), now)
		if err == nil {
			t.Errorf("version %d replaced version 3", old.Version)
		}
	}

	// A deploy key cannot sign a list, nor can a root not in the list.
	fourth := third
	fourth.Version = 4
	_, err = latest.Accept(sign(t, fourth, newLaptop), now)
	if err == nil {
		t.Error("a deploy key signed a list")
	}
	_, err = latest.Accept(sign(t, fourth, hybridKey(t, "x")), now)
	if err == nil {
		t.Error("a root not in the list signed it")
	}
	// Nor can another list take its place.
	other := fourth
	other.Name = "project"
	_, err = latest.Accept(sign(t, other, root), now)
	if err == nil {
		t.Error("a list of another name was accepted")
	}
}

func TestAddAnotherRoot(t *testing.T) {
	root, spare, laptop := hybridKey(t, "r"), hybridKey(t, "s"), edSigner("d")
	first := firstList(root, laptop)
	current, err := AcceptFirst(sign(t, first, root), []PublicKey{root.Public()}, now)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Version = 2
	second.Keys = append(cloneEntries(first.Keys), Entry{Key: spare.Public(), Label: "spare", Scopes: []string{ScopeRoot}})
	current, err = current.Accept(sign(t, second, root), now)
	if err != nil {
		t.Fatal(err)
	}
	// The spare root can now sign, even a version that removes the first.
	third := second
	third.Version = 3
	third.Keys = []Entry{second.Keys[2], second.Keys[1]}
	current, err = current.Accept(sign(t, third, spare), now)
	if err != nil {
		t.Fatalf("the added root could not sign: %v", err)
	}
	fourth := third
	fourth.Version = 4
	_, err = current.Accept(sign(t, fourth, root), now)
	if err == nil {
		t.Fatal("a removed root signed a list")
	}
}

func TestAcceptFirst(t *testing.T) {
	root, laptop := hybridKey(t, "r"), edSigner("d")
	list := firstList(root, laptop)
	_, err := AcceptFirst(sign(t, list, root), []PublicKey{hybridKey(t, "x").Public()}, now)
	if err == nil {
		t.Error("accepted a list signed by a root not given")
	}
	// A root given must also be a root in the list it signs.
	other := hybridKey(t, "o")
	_, err = AcceptFirst(sign(t, list, other), []PublicKey{other.Public()}, now)
	if err == nil {
		t.Error("accepted a list from a root it does not name")
	}
	// A list's payload must be one the signer signed, with no field unknown.
	envelope := sign(t, list, root)
	envelope.Payload = bytes.Replace(envelope.Payload, []byte(`"version":1`), []byte(`"version":9`), 1)
	_, err = AcceptFirst(envelope, []PublicKey{root.Public()}, now)
	if err == nil {
		t.Error("accepted a list changed after signing")
	}
	payload := append([]byte(`{"extra":1,`), sign(t, list, root).Payload[1:]...)
	signed, err := Seal(keyListPrefix, payload, root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = AcceptFirst(signed, []PublicKey{root.Public()}, now)
	if err == nil {
		t.Error("accepted a list with an unknown field")
	}
}

// cloneEntries returns a copy of entries, so that one version's list is not changed
// by building the next.
func cloneEntries(entries []Entry) []Entry {
	return append([]Entry(nil), entries...)
}
