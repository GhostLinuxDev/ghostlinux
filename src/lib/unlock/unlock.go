// Package unlock is the knock ghost unlock sends a node to let its address
// reach the deploy API for a while, when deploy_from leaves it out. The knock
// is one UDP datagram to the deploy API's port, signed with a deploy key,
// which the node never answers.
package unlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

// Size is the length of a knock: magic, time, minutes, nonce, key and
// signature.
const Size = len(magic) + 8 + 2 + NonceSize + ed25519.PublicKeySize + ed25519.SignatureSize

// NonceSize is the length of a knock's random nonce.
const NonceSize = 16

// MaxDuration is the longest a knock lets an address in.
const MaxDuration = 30 * time.Minute

const magic = "GHU1"

// signedSize is the length of the part of a knock its signature covers.
const signedSize = Size - ed25519.SignatureSize

// A Knock asks a node to let the address it came from reach the deploy API.
type Knock struct {
	// Time is when it was made, and Duration how long it asks for.
	Time     time.Time
	Duration time.Duration
	Nonce    [NonceSize]byte
	// Key is the deploy key that signed it.
	Key ed25519.PublicKey

	packet []byte
}

// Make returns a knock for the node that runs app, signed with key, that
// asks for duration from now.
func Make(key ed25519.PrivateKey, app string, duration time.Duration, now time.Time) ([]byte, error) {
	minutes := duration / time.Minute
	if minutes < 1 || duration > MaxDuration {
		return nil, errors.New("an unlock lasts from a minute to 30 minutes")
	}
	packet := make([]byte, 0, Size)
	packet = append(packet, magic...)
	packet = binary.BigEndian.AppendUint64(packet, uint64(now.Unix()))
	packet = binary.BigEndian.AppendUint16(packet, uint16(minutes))
	nonce := make([]byte, NonceSize)
	_, err := rand.Read(nonce)
	if err != nil {
		return nil, err
	}
	packet = append(packet, nonce...)
	packet = append(packet, key.Public().(ed25519.PublicKey)...)
	return append(packet, ed25519.Sign(key, message(app, packet))...), nil
}

// Parse reads a knock without checking its signature.
func Parse(packet []byte) (Knock, error) {
	if len(packet) != Size || !bytes.HasPrefix(packet, []byte(magic)) {
		return Knock{}, errors.New("not a knock")
	}
	rest := packet[len(magic):]
	knock := Knock{packet: packet}
	knock.Time = time.Unix(int64(binary.BigEndian.Uint64(rest)), 0)
	knock.Duration = time.Duration(binary.BigEndian.Uint16(rest[8:])) * time.Minute
	rest = rest[10:]
	copy(knock.Nonce[:], rest)
	rest = rest[NonceSize:]
	knock.Key = ed25519.PublicKey(bytes.Clone(rest[:ed25519.PublicKeySize]))
	return knock, nil
}

// Verify reports whether the knock's key signed it for the node that runs
// app.
func (k Knock) Verify(app string) bool {
	if len(k.packet) != Size {
		return false
	}
	return ed25519.Verify(k.Key, message(app, k.packet[:signedSize]), k.packet[signedSize:])
}

// message is what a knock's signature covers: the app of the node it is for,
// so that it lets no one into another app's nodes, and the knock itself.
func message(app string, signed []byte) []byte {
	return append([]byte("ghost unlock\n"+app+"\n"), signed...)
}
