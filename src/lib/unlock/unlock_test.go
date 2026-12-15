package unlock

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestKnock(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	packet, err := Make(private, "shop", 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != Size {
		t.Fatalf("a knock of %d bytes, want %d", len(packet), Size)
	}
	knock, err := Parse(packet)
	if err != nil {
		t.Fatal(err)
	}
	if !knock.Time.Equal(now) || knock.Duration != 10*time.Minute || !knock.Key.Equal(public) {
		t.Fatalf("parsed %+v", knock)
	}
	if !knock.Verify("shop") {
		t.Fatal("a knock did not verify")
	}
	if knock.Verify("other") {
		t.Fatal("a knock for one app verified for another")
	}

	changed := append([]byte(nil), packet...)
	changed[12]++
	knock, err = Parse(changed)
	if err != nil || knock.Verify("shop") {
		t.Fatalf("a changed knock: %v, verified %t", err, knock.Verify("shop"))
	}
	for _, bad := range [][]byte{nil, packet[:Size-1], append(append([]byte(nil), packet...), 0), append([]byte("XXXX"), packet[4:]...)} {
		_, err := Parse(bad)
		if err == nil {
			t.Errorf("parsed a bad knock of %d bytes", len(bad))
		}
	}
	for _, duration := range []time.Duration{0, time.Second, MaxDuration + time.Minute} {
		_, err := Make(private, "shop", duration, now)
		if err == nil {
			t.Errorf("made a knock for %s", duration)
		}
	}
}
