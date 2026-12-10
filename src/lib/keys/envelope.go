package keys

import (
	"bytes"
	"encoding/json"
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
//
// Marshalled with encoding/json it holds the payload in base64, as nodes
// have always read it. A file for people to read is written with Readable,
// which holds the payload as JSON under "signed". Both are read.
type Envelope struct {
	Payload   []byte    `json:"payload"`
	Key       PublicKey `json:"key"`
	Signature []byte    `json:"signature"`
}

// readable is an envelope as Readable writes it.
type readable struct {
	Signed    json.RawMessage `json:"signed"`
	Key       PublicKey       `json:"key"`
	Signature []byte          `json:"signature"`
}

// Readable returns the envelope as indented JSON, with the payload as JSON
// under "signed", so that people can read what was signed. The signature
// covers the payload with no spaces between its tokens: indenting it, or
// any change to its spaces, leaves it valid, but any other change does not.
func (e Envelope) Readable() ([]byte, error) {
	if !compact(e.Payload) {
		return nil, errors.New("only a compact JSON payload can be written readably")
	}
	// The payload is written as it is: escaping <, > or & for HTML would
	// change the bytes that were signed.
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(readable{Signed: e.Payload, Key: e.Key, Signature: e.Signature})
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// UnmarshalJSON reads an envelope in either form: with the payload as JSON
// under "signed", or in base64 under "payload".
func (e *Envelope) UnmarshalJSON(data []byte) error {
	var fields struct {
		Signed    json.RawMessage `json:"signed"`
		Payload   []byte          `json:"payload"`
		Key       PublicKey       `json:"key"`
		Signature []byte          `json:"signature"`
	}
	err := json.Unmarshal(data, &fields)
	if err != nil {
		return err
	}
	payload := fields.Payload
	if len(fields.Signed) != 0 {
		if len(fields.Payload) != 0 {
			return errors.New("an envelope holds its payload once, as signed or as payload")
		}
		var signed bytes.Buffer
		err = json.Compact(&signed, fields.Signed)
		if err != nil {
			return err
		}
		payload = signed.Bytes()
	}
	*e = Envelope{Payload: payload, Key: fields.Key, Signature: fields.Signature}
	return nil
}

// compact reports whether payload is JSON with no spaces between its
// tokens, as json.Marshal writes it.
func compact(payload []byte) bool {
	var out bytes.Buffer
	err := json.Compact(&out, payload)
	return err == nil && bytes.Equal(out.Bytes(), payload)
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
