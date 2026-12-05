// Package keys writes and reads public keys as text. A key is written as
// algorithm:key, such as ed25519:<64 hex digits>, so that whoever reads it
// knows what kind of key it is. Each algorithm a node accepts is named here,
// and nowhere else.
package keys

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Ed25519 names an Ed25519 key, written as 64 hex digits.
const Ed25519 = "ed25519"

// Format returns key as algorithm:key.
func Format(key ed25519.PublicKey) string {
	return Ed25519 + ":" + hex.EncodeToString(key)
}

// Parse reads one key written by Format. A bare 64 hex digits, as ghost wrote
// keys before they named their algorithm, is read as an Ed25519 key.
//
// Reading bare keys is to be removed once we have rolled our keys on every
// node, so that each node carries only keys that name their algorithm.
func Parse(text string) (ed25519.PublicKey, error) {
	algorithm, encoded, named := strings.Cut(text, ":")
	if !named {
		algorithm, encoded = Ed25519, text
	}
	if algorithm != Ed25519 {
		return nil, fmt.Errorf("unknown key algorithm %q", algorithm)
	}
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return key, nil
}

// ParseList reads keys written one to a line. Blank lines are ignored, and a
// list with no key is an error.
func ParseList(data []byte) ([]ed25519.PublicKey, error) {
	var list []ed25519.PublicKey
	for _, line := range strings.Fields(string(data)) {
		key, err := Parse(line)
		if err != nil {
			return nil, err
		}
		list = append(list, key)
	}
	if len(list) == 0 {
		return nil, errors.New("no public key")
	}
	return list, nil
}
