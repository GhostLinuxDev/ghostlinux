// Package claim lets an operator claim a node that holds no roots, with the
// code the node prints on its console. Whoever reads the console runs ghost
// enrol with the code, which sends the operator's roots and key list with a
// MAC under the code over the node key ghost saw. The node answers with a MAC
// of its own, so neither side can be impersonated or relayed.
//
// Before a claim, ghost cannot verify the node's certificate, so something
// between them could pose as the node to collect ghost's MAC and search the
// codes offline. The console code therefore has two parts: a secret of 50
// bits, and a check of 40 bits, a MAC under the secret over the node key's
// fingerprint. ghost sends nothing that depends on the code until the key it
// reached gives the check the console shows, and without the secret no key can
// be made to give it. The node sends its own MAC only after ghost's checks, so
// posing as ghost gains nothing either.
//
// The MAC key comes from the secret through PBKDF2 with a salt the node makes
// with each code, so that even a MAC that did leak could not be checked
// against every secret in any useful time.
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

// alphabet is Crockford's base 32: no I, L, O or U, so a code read from a
// console is not mistyped.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// length is the number of characters in a code's secret, 5 bits each.
const length = 10

// checkLength is the number of characters in a code's check of the node key.
const checkLength = 8

// SaltSize is the size of the salt a node makes with each code.
const SaltSize = 16

// Iterations is how many rounds of PBKDF2 make a code's key. Each side
// derives it once per code. Tests lower it.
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

// A Payload is what ghost sends to claim a node: the node key it saw, and
// what the node is to trust, as in PUT /v1/keys with roots.
type Payload struct {
	// Fingerprint is the key of the node ghost reached, as identity
	// fingerprints it. A node refuses a claim naming another key.
	Fingerprint string           `json:"fingerprint"`
	Roots       []keys.PublicKey `json:"roots"`
	Scopes      []string         `json:"scopes"`
	List        keys.Envelope    `json:"list"`
}

// A Request is the body of POST /v1/claim. The MAC is over the payload's
// bytes as sent, so neither side encodes it again to check it.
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
	salt := make([]byte, SaltSize)
	_, err := rand.Read(salt)
	if err != nil {
		return nil, err
	}
	return salt, nil
}

// Console returns the code a node shows on its console: the secret and the
// check, in groups of five, five, four and four.
func Console(secret, check string) string {
	return secret[:5] + "-" + secret[5:] + "-" + check[:4] + "-" + check[4:]
}

// Split returns the secret and the check of a console code, from how a person
// may type it: any case, with or without dashes and spaces, and O, I and L for
// 0 and 1.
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
	if len(salt) != SaltSize {
		return nil, errors.New("the node gave a salt of the wrong size")
	}
	return pbkdf2.Key(sha256.New, secret, append([]byte(keyLabel), salt...), Iterations, sha256.Size)
}

// Check returns the check of the node key with fingerprint, under key: what
// the console shows after the secret.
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
