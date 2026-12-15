package deploy

import (
	"crypto/ed25519"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/unlock"
)

// A knock signed by a deploy key lets its address in until it expires, once,
// and a knock that is old, for another app or by another key lets in no one.
func TestUnlocks(t *testing.T) {
	keyring, err := keys.NewKeyring([]ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	u := NewUnlocks(keyring, func() string { return "shop" })
	u.clock = func() time.Time { return now }
	var told []string
	u.Unlocked = func(address netip.Addr, key string, until time.Time) { told = append(told, address.String()) }
	knock := func(key ed25519.PrivateKey, app string, made time.Time) []byte {
		t.Helper()
		packet, err := unlock.Make(key, app, 10*time.Minute, made)
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}
	from := netip.MustParseAddr("203.0.113.9")
	stranger := ed25519.NewKeyFromSeed([]byte(strings.Repeat("s", ed25519.SeedSize)))

	for _, test := range []struct {
		name   string
		packet []byte
		want   string
	}{
		{"junk", []byte("hello"), ""},
		{"a knock by another key", knock(stranger, "shop", now), "not a deploy key"},
		{"a knock for another app", knock(testKey, "other", now), "signature"},
		{"an old knock", knock(testKey, "shop", now.Add(-3*time.Minute)), "too far"},
	} {
		err := u.Take(test.packet, from)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: %v, want %q", test.name, err, test.want)
		}
		if u.Allows(from) {
			t.Fatalf("%s let its address in", test.name)
		}
	}

	good := knock(testKey, "shop", now)
	err = u.Take(good, from)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Allows(from) || u.Allows(netip.MustParseAddr("203.0.113.10")) || len(told) != 1 {
		t.Fatalf("after a knock: allowed %t, told %v", u.Allows(from), told)
	}
	err = u.Take(good, netip.MustParseAddr("198.51.100.1"))
	if err == nil || !strings.Contains(err.Error(), "before") {
		t.Fatalf("a knock sent again: %v", err)
	}
	now = now.Add(10 * time.Minute)
	if u.Allows(from) {
		t.Fatal("an unlock outlasted its knock")
	}

	// A node that runs no app takes no knock.
	u.App = func() string { return "" }
	err = u.Take(knock(testKey, "", now), from)
	if err == nil || u.Allows(from) {
		t.Fatalf("a node with no app took a knock: %v", err)
	}
}
