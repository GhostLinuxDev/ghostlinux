// Package keys holds the keys a node trusts and how it trusts them: public
// keys that name their algorithm, such as ed25519:<64 hex digits>, signed
// envelopes, and versioned key lists signed by roots.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// algEd25519 names an Ed25519 key, written as 64 hex digits.
const algEd25519 = "ed25519"

// algMLDSA65Ed25519 names a hybrid key: an ML-DSA-65 public key followed by an
// Ed25519 one, written as hex. Its signatures hold one of each, and are good
// only if both verify.
const algMLDSA65Ed25519 = "mldsa65-ed25519"

// A PublicKey is a public key that names its algorithm. The zero PublicKey
// is no key, and verifies nothing.
type PublicKey struct {
	algorithm string
	raw       []byte
}

// Ed25519Key returns key as a PublicKey.
func Ed25519Key(key ed25519.PublicKey) PublicKey {
	return PublicKey{algEd25519, bytes.Clone(key)}
}

// ParsePublicKey reads a key written as algorithm:hex. Every key names its
// algorithm, so bare hex is refused.
func ParsePublicKey(text string) (PublicKey, error) {
	algorithm, encoded, named := strings.Cut(text, ":")
	if !named {
		return PublicKey{}, errors.New("a key must name its algorithm, as algorithm:hex")
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return PublicKey{}, fmt.Errorf("invalid %s public key", algorithm)
	}
	switch algorithm {
	case algEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return PublicKey{}, errors.New("invalid algEd25519 public key")
		}
	case algMLDSA65Ed25519:
		_, _, err = splitHybrid(raw)
		if err != nil {
			return PublicKey{}, err
		}
	default:
		return PublicKey{}, fmt.Errorf("unknown key algorithm %q", algorithm)
	}
	return PublicKey{algorithm, raw}, nil
}

// Algorithm returns the key's algorithm, such as ed25519.
func (k PublicKey) Algorithm() string { return k.algorithm }

// IsZero reports whether k is no key.
func (k PublicKey) IsZero() bool { return k.algorithm == "" }

// Ed25519 returns the key as an Ed25519 key, for TLS, and false if it is of
// another algorithm.
func (k PublicKey) Ed25519() (ed25519.PublicKey, bool) {
	if k.algorithm != algEd25519 {
		return nil, false
	}
	return bytes.Clone(k.raw), true
}

// String returns the key as algorithm:hex.
func (k PublicKey) String() string {
	if k.IsZero() {
		return ""
	}
	return k.algorithm + ":" + hex.EncodeToString(k.raw)
}

// Equal reports whether k and other are the same key.
func (k PublicKey) Equal(other PublicKey) bool {
	return k.algorithm == other.algorithm && bytes.Equal(k.raw, other.raw)
}

// Fingerprint returns the SHA-256 of the key as algorithm:hex, so that it
// names the algorithm too, written as sha256:hex. Anyone can check it with
// shasum -a 256 over the key's text, with no newline.
func (k PublicKey) Fingerprint() string {
	sum := sha256.Sum256([]byte(k.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MarshalText writes the key as algorithm:hex.
func (k PublicKey) MarshalText() ([]byte, error) {
	if k.IsZero() {
		return nil, errors.New("no key")
	}
	return []byte(k.String()), nil
}

// UnmarshalText reads a key written as algorithm:hex.
func (k *PublicKey) UnmarshalText(text []byte) error {
	key, err := ParsePublicKey(string(text))
	if err != nil {
		return err
	}
	*k = key
	return nil
}

// Verify reports whether signature is the key's signature of message.
func (k PublicKey) Verify(message, signature []byte) error {
	switch k.algorithm {
	case algEd25519:
		if !ed25519.Verify(k.raw, message, signature) {
			return errors.New("invalid algEd25519 signature")
		}
		return nil
	case algMLDSA65Ed25519:
		return verifyHybrid(k.raw, message, signature)
	}
	return errors.New("no key to verify with")
}

// splitHybrid returns the two halves of a hybrid public key.
func splitHybrid(raw []byte) (*mldsa.PublicKey, ed25519.PublicKey, error) {
	size := mldsa.MLDSA65().PublicKeySize()
	if len(raw) != size+ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid mldsa65-ed25519 public key")
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[:size])
	if err != nil {
		return nil, nil, errors.New("invalid mldsa65-ed25519 public key")
	}
	return ml, ed25519.PublicKey(raw[size:]), nil
}

func verifyHybrid(raw, message, signature []byte) error {
	ml, ed, err := splitHybrid(raw)
	if err != nil {
		return err
	}
	size := mldsa.MLDSA65().SignatureSize()
	if len(signature) != size+ed25519.SignatureSize {
		return errors.New("invalid mldsa65-ed25519 signature length")
	}
	// The signature is good only if both halves verify.
	mlErr := mldsa.Verify(ml, message, signature[:size], &mldsa.Options{Context: hybridContext})
	edOK := ed25519.Verify(ed, message, signature[size:])
	if mlErr != nil || !edOK {
		return errors.New("invalid mldsa65-ed25519 signature")
	}
	return nil
}
