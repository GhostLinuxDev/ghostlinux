package keys

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// SeedSize is the size of the seed every private key here is made from.
const SeedSize = 32

// hybridContext is the ML-DSA context of a hybrid key's signatures.
const hybridContext = "ghostlinux mldsa65-ed25519"

// The HKDF labels that make each half of a hybrid key from its seed.
const (
	hybridMLDSALabel   = "ghostlinux mldsa65-ed25519 v1 mldsa65"
	hybridEd25519Label = "ghostlinux mldsa65-ed25519 v1 ed25519"
)

// A Signer holds a private key.
type Signer interface {
	// Public returns the signer's public key.
	Public() PublicKey
	// Sign returns the signature of message.
	Sign(message []byte) ([]byte, error)
}

// ed25519Signer signs with an Ed25519 key.
type ed25519Signer struct{ key ed25519.PrivateKey }

// Ed25519Signer returns key as a Signer.
func Ed25519Signer(key ed25519.PrivateKey) Signer { return ed25519Signer{key} }

func (s ed25519Signer) Public() PublicKey {
	return Ed25519Key(s.key.Public().(ed25519.PublicKey))
}

func (s ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.key, message), nil
}

// A HybridKey is an ML-DSA-65 key and an Ed25519 key made from one seed, so
// that it is kept as one sealed file with one passphrase.
type HybridKey struct {
	seed []byte
	ml   *mldsa.PrivateKey
	ed   ed25519.PrivateKey
}

// GenerateHybridKey makes a hybrid key from a new random seed.
func GenerateHybridKey() (*HybridKey, error) {
	seed := make([]byte, SeedSize)
	// rand.Read never fails.
	rand.Read(seed)
	return NewHybridKey(seed)
}

// NewHybridKey makes the hybrid key of seed. Each half is made from the seed
// through HKDF-SHA256 with a label of its own.
func NewHybridKey(seed []byte) (*HybridKey, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("invalid hybrid key seed length")
	}
	mlSeed, err := hkdf.Key(sha256.New, seed, nil, hybridMLDSALabel, mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	edSeed, err := hkdf.Key(sha256.New, seed, nil, hybridEd25519Label, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, err
	}
	return &HybridKey{seed: append([]byte(nil), seed...), ml: ml, ed: ed25519.NewKeyFromSeed(edSeed)}, nil
}

// Seed returns the seed the key was made from, to be sealed.
func (k *HybridKey) Seed() []byte { return append([]byte(nil), k.seed...) }

// Public returns the key's public key.
func (k *HybridKey) Public() PublicKey {
	raw := append(k.ml.PublicKey().Bytes(), k.ed.Public().(ed25519.PublicKey)...)
	return PublicKey{algMLDSA65Ed25519, raw}
}

// Sign returns an ML-DSA-65 signature of message followed by an Ed25519 one.
func (k *HybridKey) Sign(message []byte) ([]byte, error) {
	ml, err := k.ml.Sign(nil, message, &mldsa.Options{Context: hybridContext})
	if err != nil {
		return nil, err
	}
	return append(ml, ed25519.Sign(k.ed, message)...), nil
}
