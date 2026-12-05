package intent

import (
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
)

func TestSignAndVerify(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	want := Intent{Schema: 1, App: "demo", Release: strings.Repeat("a", 64), Config: ConfigHash(nil), Nonce: "n",
		HealthPath: "/health", HealthTimeout: "15s", OutboundPorts: []int{443, 5432}}
	signed, err := Sign(key, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.Verify(public)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("verify: %+v, %v", got, err)
	}

	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	changed := Signed{Intent: []byte(strings.Replace(string(signed.Intent), "demo", "evil", 1)), Signature: signed.Signature}
	// The key also signs release manifests, as their exact bytes.
	asManifest := Signed{Intent: signed.Intent, Signature: ed25519.Sign(key, signed.Intent)}
	for name, test := range map[string]struct {
		signed Signed
		key    ed25519.PublicKey
	}{
		"another key":          {signed, other.Public().(ed25519.PublicKey)},
		"no key":               {signed, nil},
		"changed intent":       {changed, public},
		"no intent":            {Signed{}, public},
		"signed as a manifest": {asManifest, public},
	} {
		_, err := test.signed.Verify(test.key)
		if err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if ConfigHash(nil) != ConfigHash([]byte{}) || ConfigHash(nil) == ConfigHash([]byte("KEY=1\n")) {
		t.Error("config hashes do not tell configs apart")
	}
}

func TestSystemStatement(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	want := System{Schema: 1, Component: ComponentGoHost, SHA256: strings.Repeat("a", 64), Size: 3, Nonce: "n"}
	signed, err := SignSystem(key, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.VerifySystem(public)
	if err != nil || got != want {
		t.Fatalf("verify: %+v, %v", got, err)
	}
	// A statement of one kind is never accepted as another.
	_, err = signed.Verify(public)
	if err == nil {
		t.Error("a system update statement verified as a deploy intent")
	}
	_, err = signed.VerifyCertificate(public)
	if err == nil {
		t.Error("a system update statement verified as a certificate statement")
	}
	deploy, err := Sign(key, Intent{App: "demo", Release: want.SHA256, Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = deploy.VerifySystem(public)
	if err == nil {
		t.Error("a deploy intent verified as a system update statement")
	}
	changed := Signed{Intent: []byte(strings.Replace(string(signed.Intent), `"size":3`, `"size":4`, 1)), Signature: signed.Signature}
	_, err = changed.VerifySystem(public)
	if err == nil {
		t.Error("a changed system update statement verified")
	}
	// A statement for one component cannot be turned into one for another.
	other := Signed{Intent: []byte(strings.Replace(string(signed.Intent), `"gohost"`, `"`+ComponentKernel+`"`, 1)), Signature: signed.Signature}
	_, err = other.VerifySystem(public)
	if err == nil {
		t.Error("a statement for GoHost verified for the kernel")
	}
}

func TestCertificateStatement(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	chain := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
	want := Certificate{Schema: 1, App: "demo", SHA256: CertificateHash(chain), Nonce: "n", Settings: ConfigHash(nil)}
	signed, err := SignCertificate(key, Certificate{App: want.App, SHA256: want.SHA256, Nonce: want.Nonce, Settings: want.Settings})
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.VerifyCertificate(public)
	if err != nil || got != want {
		t.Fatalf("verify: %+v, %v", got, err)
	}
	if CertificateHash(chain) != ConfigHash(chain) || CertificateHash(chain) == CertificateHash(nil) {
		t.Error("the hash of a chain is not that of its bytes")
	}
	// A statement of one kind is never accepted as another.
	_, err = signed.Verify(public)
	if err == nil {
		t.Error("a certificate statement verified as a deploy intent")
	}
	_, err = signed.VerifySystem(public)
	if err == nil {
		t.Error("a certificate statement verified as a system update statement")
	}
	other := ed25519.NewKeyFromSeed(append(make([]byte, ed25519.SeedSize-1), 1)).Public().(ed25519.PublicKey)
	_, err = signed.VerifyCertificate(other)
	if err == nil {
		t.Error("a certificate statement verified with another key")
	}
	changed := Signed{Intent: []byte(strings.Replace(string(signed.Intent), `"nonce":"n"`, `"nonce":"m"`, 1)), Signature: signed.Signature}
	_, err = changed.VerifyCertificate(public)
	if err == nil {
		t.Error("a changed certificate statement verified")
	}
}

func TestRestartStatement(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	want := Restart{Schema: 1, Nonce: "n"}
	signed, err := SignRestart(key, Restart{Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.VerifyRestart(public)
	if err != nil || got != want {
		t.Fatalf("verify: %+v, %v", got, err)
	}
	// A statement of one kind is never accepted as another.
	_, err = signed.VerifySystem(public)
	if err == nil {
		t.Error("a restart statement verified as a system update statement")
	}
	_, err = signed.Verify(public)
	if err == nil {
		t.Error("a restart statement verified as a deploy intent")
	}
	system, err := SignSystem(key, System{Component: ComponentGoHost, Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = system.VerifyRestart(public)
	if err == nil {
		t.Error("a system update statement verified as a restart statement")
	}
	changed := Signed{Intent: []byte(strings.Replace(string(signed.Intent), `"nonce":"n"`, `"nonce":"m"`, 1)), Signature: signed.Signature}
	_, err = changed.VerifyRestart(public)
	if err == nil {
		t.Error("a changed restart statement verified")
	}
	other := ed25519.NewKeyFromSeed(append(make([]byte, ed25519.SeedSize-1), 1)).Public().(ed25519.PublicKey)
	_, err = signed.VerifyRestart(other)
	if err == nil {
		t.Error("a restart statement verified with another key")
	}
}
