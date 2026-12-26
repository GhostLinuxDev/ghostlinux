package passphrase

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

func init() {
	// The real round count takes a noticeable time on every open.
	Rounds = 1000
}

func TestSealSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	sealed, err := Seal(seed, "correct horse")
	testutil.NoError(t, err)
	if !IsSealed(sealed) || bytes.Contains(sealed, seed) || len(sealed) == ed25519.SeedSize {
		t.Fatal("sealed file is not sealed")
	}
	opened, err := unseal(sealed, "correct horse")
	if err != nil || !bytes.Equal(opened, seed) {
		t.Fatalf("open: %x, %v", opened, err)
	}
	_, err = unseal(sealed, "wrong")
	if !errors.Is(err, ErrWrong) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	again, err := Seal(seed, "correct horse")
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatalf("sealing twice gave the same file: %v", err)
	}

	// The round count is authenticated, so a file cannot be weakened.
	fewer := bytes.Clone(sealed)
	fewer[len(sealedMagic)+3]--
	lastByte := bytes.Clone(sealed)
	lastByte[len(lastByte)-1] ^= 1
	noRounds := bytes.Clone(sealed)
	copy(noRounds[len(sealedMagic):], []byte{0, 0, 0, 0})
	for name, data := range map[string][]byte{
		"fewer rounds": fewer, "changed seed": lastByte, "no rounds": noRounds,
		"cut short": sealed[:len(sealed)-1], "header only": sealed[:len(sealedMagic)], "plain seed": seed,
	} {
		_, err := unseal(data, "correct horse")
		if err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	_, err = Seal(seed, "")
	if err == nil {
		t.Error("sealed with an empty passphrase")
	}
	_, err = Seal(seed[:10], "correct horse")
	if err == nil {
		t.Error("sealed a short seed")
	}
}
