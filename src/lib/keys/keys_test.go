package keys

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

var testKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize))).Public().(ed25519.PublicKey)

func TestFormatNamesTheAlgorithm(t *testing.T) {
	text := Format(testKey)
	if text != "ed25519:"+hex.EncodeToString(testKey) {
		t.Fatalf("Format: %s", text)
	}
	key, err := Parse(text)
	if err != nil || !key.Equal(testKey) {
		t.Fatalf("Parse(Format(key)): %x, %v", key, err)
	}
}

func TestParse(t *testing.T) {
	bare := hex.EncodeToString(testKey)
	for _, test := range []struct {
		name, text string
		ok         bool
		message    string
	}{
		{"named", "ed25519:" + bare, true, ""},
		{"bare, as ghost wrote keys before", bare, true, ""},
		{"capital hex", "ed25519:" + strings.ToUpper(bare), true, ""},
		{"unknown algorithm", "rsa:" + bare, false, `unknown key algorithm "rsa"`},
		{"algorithm in capitals", "ED25519:" + bare, false, `unknown key algorithm "ED25519"`},
		{"no key", "ed25519:", false, "invalid Ed25519 public key"},
		{"short", "ed25519:" + bare[:10], false, "invalid Ed25519 public key"},
		{"long", "ed25519:" + bare + "00", false, "invalid Ed25519 public key"},
		{"not hex", "ed25519:" + strings.Repeat("zz", ed25519.PublicKeySize), false, "invalid Ed25519 public key"},
		{"two algorithms", "ed25519:ed25519:" + bare, false, "invalid Ed25519 public key"},
	} {
		key, err := Parse(test.text)
		if test.ok {
			if err != nil || !key.Equal(testKey) {
				t.Errorf("%s: %x, %v", test.name, key, err)
			}
			continue
		}
		if err == nil || err.Error() != test.message {
			t.Errorf("%s: got %v, want %q", test.name, err, test.message)
		}
	}
}

func TestParseList(t *testing.T) {
	first := Format(testKey)
	second := strings.Repeat("ab", ed25519.PublicKeySize)
	for _, test := range []struct {
		name, data string
		want       int
	}{
		{"one key", first + "\n", 1},
		{"named and bare keys", first + "\n\n" + second + "\n", 2},
		{"no key", "\n", 0},
		{"short key", first[:10] + "\n", 0},
		{"one bad key", first + "\nnot a key\n", 0},
		{"one unknown algorithm", first + "\nmldsa65-ed25519:00\n", 0},
	} {
		list, err := ParseList([]byte(test.data))
		if len(list) != test.want || (err == nil) != (test.want > 0) {
			t.Errorf("%s: %d keys, %v", test.name, len(list), err)
		}
	}
}
