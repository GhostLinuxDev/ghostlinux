package passphrase

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// A sealed key file is the magic line, the PBKDF2 round count as four
// big-endian bytes, a 16 byte salt, a 12 byte nonce and the seed encrypted
// with AES-256-GCM. A file of exactly 32 bytes is a seed with no passphrase.
const sealedMagic = "ghost sealed key v1\n"

const (
	sealedSaltSize = 16
	// maxSealRounds stops a damaged file asking for hours of work.
	maxSealRounds = 50_000_000
)

// Rounds is the PBKDF2-SHA256 round count for new files. Tests lower it.
var Rounds uint32 = 600_000

// ErrWrong means a passphrase does not open a sealed key.
var ErrWrong = errors.New("wrong passphrase")

// IsSealed reports whether data is a key file protected by a passphrase.
func IsSealed(data []byte) bool {
	return bytes.HasPrefix(data, []byte(sealedMagic))
}

// Seal encrypts an Ed25519 seed with a key made from passphrase.
func Seal(seed []byte, passphrase string) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid Ed25519 seed length")
	}
	if passphrase == "" {
		return nil, errors.New("the passphrase must not be empty")
	}
	header := binary.BigEndian.AppendUint32([]byte(sealedMagic), Rounds)
	salt := make([]byte, sealedSaltSize)
	// rand.Read never fails.
	rand.Read(salt)
	header = append(header, salt...)
	aead, err := sealCipher(passphrase, salt, Rounds)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	// The header is authenticated, so the round count cannot be lowered.
	return aead.Seal(append(header, nonce...), nonce, seed, header), nil
}

// unseal returns the seed in a sealed file. It returns ErrWrong when the
// passphrase does not open it.
func unseal(data []byte, passphrase string) ([]byte, error) {
	headerSize := len(sealedMagic) + 4 + sealedSaltSize
	if !IsSealed(data) || len(data) < headerSize {
		return nil, errors.New("not a sealed key")
	}
	header := data[:headerSize]
	rounds := binary.BigEndian.Uint32(header[len(sealedMagic):])
	if rounds == 0 || rounds > maxSealRounds {
		return nil, errors.New("sealed key has an invalid round count")
	}
	aead, err := sealCipher(passphrase, header[len(sealedMagic)+4:], rounds)
	if err != nil {
		return nil, err
	}
	rest := data[headerSize:]
	if len(rest) != aead.NonceSize()+ed25519.SeedSize+aead.Overhead() {
		return nil, errors.New("sealed key has an invalid length")
	}
	seed, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], header)
	if err != nil {
		return nil, ErrWrong
	}
	return seed, nil
}

func sealCipher(passphrase string, salt []byte, rounds uint32) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, int(rounds), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
