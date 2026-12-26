// Package claim enrols a node without roots using its console code.
// The code combines a 50-bit secret and a 40-bit check of the node key.
// Each code has a fresh salt for deriving the MAC key with PBKDF2.
//
// To prevent offline guessing by an impostor, ghost verifies the fingerprint
// check before sending anything derived from the code. The request MAC binds
// the observed node key to the operator's roots and key list. The node sends
// its own proof only after verifying the request.
package claim

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Crockford base32 avoids ambiguous console characters.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// length is the number of characters in a code's secret, 5 bits each.
const length = 10

// checkLength is the number of characters in a code's check of the node key.
const checkLength = 8

// saltSize is the size of the salt a node makes with each code.
const saltSize = 16

// Iterations sets the PBKDF2 cost per code. Tests lower it.
var Iterations = 600_000

// The labels that keep a MAC from one use being taken for another.
const (
	keyLabel     = "ghostlinux claim key v1\n"
	requestLabel = "ghostlinux claim v1\n"
	replyLabel   = "ghostlinux claim reply v1\n"
	checkLabel   = "ghostlinux claim check v1\n"
)

// An Offer is a node's answer to GET /v1/claim.
type Offer struct {
	// Claimed is set once the node holds roots, and takes no claim.
	Claimed bool `json:"claimed"`
	// Salt goes with the node's current code. It is empty once claimed.
	Salt []byte `json:"salt,omitempty"`
}

// Payload binds the operator's roots and key list to the observed node key.
type Payload struct {
	// Fingerprint must match the receiving node's key.
	Fingerprint string           `json:"fingerprint"`
	Roots       []keys.PublicKey `json:"roots"`
	Scopes      []string         `json:"scopes"`
	List        keys.Envelope    `json:"list"`
}

// Request authenticates payload bytes as sent. Verify before re-encoding.
type Request struct {
	Payload []byte `json:"payload"`
	MAC     string `json:"mac"`
}

// A Result is a node's answer to a claim it took.
type Result struct {
	Name    string `json:"name"`
	Version uint64 `json:"version"`
	// MAC proves the node knows the code.
	MAC string `json:"mac"`
}

// NewCode returns a new random secret, of ten characters.
func NewCode() (string, error) {
	random := make([]byte, length)
	_, err := rand.Read(random)
	if err != nil {
		return "", err
	}
	code := make([]byte, length)
	for i, b := range random {
		code[i] = alphabet[b%32]
	}
	return string(code), nil
}

// NewSalt returns a new random salt for a code.
func NewSalt() ([]byte, error) {
	salt := make([]byte, saltSize)
	_, err := rand.Read(salt)
	if err != nil {
		return nil, err
	}
	return salt, nil
}

// Console formats the secret and check in groups of 5, 5, 4 and 4.
func Console(secret, check string) string {
	return secret[:5] + "-" + secret[5:] + "-" + check[:4] + "-" + check[4:]
}

// Split ignores case, spaces and dashes and accepts O for 0 and I or L for 1.
func Split(code string) (string, string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case '-', ' ':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(alphabet, r) {
			return "", "", errors.New("a claim code has only the letters and digits the node's console shows")
		}
		b.WriteRune(r)
	}
	if b.Len() != length+checkLength {
		return "", "", errors.New("a claim code is the 18 letters and digits on the node's console, such as 7KQ2M-X9D4P-3HVA-T6NE")
	}
	normal := b.String()
	return normal[:length], normal[length:], nil
}

// Key returns the MAC key for a code's secret and the node's salt.
func Key(secret string, salt []byte) ([]byte, error) {
	if len(secret) != length {
		return nil, errors.New("a claim code's secret has ten letters and digits")
	}
	if len(salt) != saltSize {
		return nil, errors.New("the node gave a salt of the wrong size")
	}
	return pbkdf2.Key(sha256.New, secret, append([]byte(keyLabel), salt...), Iterations, sha256.Size)
}

// Check computes the fingerprint check printed after the console secret.
func Check(key []byte, fingerprint string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(checkLabel))
	h.Write([]byte(fingerprint))
	sum := h.Sum(nil)
	// 40 bits, 5 at a time, from the first 5 bytes.
	var bits uint64
	for _, b := range sum[:5] {
		bits = bits<<8 | uint64(b)
	}
	check := make([]byte, checkLength)
	for i := checkLength - 1; i >= 0; i-- {
		check[i] = alphabet[bits&31]
		bits >>= 5
	}
	return string(check)
}

// RequestMAC returns ghost's MAC over a payload.
func RequestMAC(key, payload []byte) string {
	return mac(key, requestLabel, payload)
}

// ReplyMAC returns the node's MAC over the payload it took.
func ReplyMAC(key, payload []byte) string {
	return mac(key, replyLabel, payload)
}

// Equal reports whether two MACs are the same, in constant time.
func Equal(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

func mac(key []byte, label string, payload []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label))
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}
