package keys

import (
	"errors"
	"fmt"
	"strings"
)

// Each signed type has its own prefix in the signed bytes, so that a
// signature on one is never accepted as another.
const (
	KeyListPrefix = "ghostlinux key list v1"
	ReleasePrefix = "ghostlinux release v1"
	ChannelPrefix = "ghostlinux channel v1"
)

// An Envelope is a signed payload that names the key that signed it, so that
// a node finds the key at once and ghost can say who signed.
type Envelope struct {
	Payload   []byte    `json:"payload"`
	Key       PublicKey `json:"key"`
	Signature []byte    `json:"signature"`
}

// Seal signs payload as the type that prefix names.
func Seal(prefix string, payload []byte, signer Signer) (Envelope, error) {
	message, err := signedBytes(prefix, payload)
	if err != nil {
		return Envelope{}, err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Payload: payload, Key: signer.Public(), Signature: signature}, nil
}

// Open returns the payload of an envelope of the type that prefix names. It
// first asks trusted whether the envelope's key may sign it, and returns
// trusted's error if not, then checks the signature.
func (e Envelope) Open(prefix string, trusted func(PublicKey) error) ([]byte, error) {
	if e.Key.IsZero() || len(e.Payload) == 0 {
		return nil, errors.New("the envelope has no key or no payload")
	}
	err := trusted(e.Key)
	if err != nil {
		return nil, err
	}
	message, err := signedBytes(prefix, e.Payload)
	if err != nil {
		return nil, err
	}
	err = e.Key.Verify(message, e.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature by %s: %w", e.Key.Fingerprint(), err)
	}
	return e.Payload, nil
}

// signedBytes returns the bytes a signature covers: the prefix, a newline and
// the payload.
func signedBytes(prefix string, payload []byte) ([]byte, error) {
	if prefix == "" || strings.Contains(prefix, "\n") {
		return nil, errors.New("invalid signed type prefix")
	}
	message := make([]byte, 0, len(prefix)+1+len(payload))
	message = append(message, prefix...)
	message = append(message, '\n')
	return append(message, payload...), nil
}
