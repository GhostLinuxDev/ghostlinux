package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Each signed type has its own prefix in the signed bytes, so that a
// signature on one is never accepted as another.
const (
	keyListPrefix = "ghostlinux key list v1"
	ReleasePrefix = "ghostlinux release v1"
	ChannelPrefix = "ghostlinux channel v1"
)

// An Envelope is a signed payload that names the key that signed it, so that
// a node finds the key at once and ghost can say who signed.
//
// Marshalled with encoding/json it holds the payload in base64, as nodes
// have always read it. A file for people to read is written with Readable,
// which holds the payload as JSON under "signed", with each key in it named
// by its fingerprint and written out in full in a block of keys at the end.
// Both are read.
type Envelope struct {
	Payload   []byte    `json:"payload"`
	Key       PublicKey `json:"key"`
	Signature []byte    `json:"signature"`
}

// readable is an envelope as Readable writes it. Key is the signer's
// fingerprint, and Keys holds every key the envelope names, by fingerprint.
type readable struct {
	Signed    json.RawMessage   `json:"signed"`
	Key       string            `json:"key"`
	Signature []byte            `json:"signature"`
	Keys      map[string]string `json:"keys"`
}

// keyToken matches a key written as a JSON string, as algorithm:hex.
var keyToken = regexp.MustCompile(`"(?:` + regexp.QuoteMeta(algEd25519) + `|` + regexp.QuoteMeta(algMLDSA65Ed25519) + `):[0-9a-f]+"`)

// Readable returns the envelope as indented JSON, with the payload as JSON
// under "signed", so that people can read what was signed. Each key in the
// payload, and the signer, is named by its fingerprint, and the keys are
// written out in full in "keys" at the end. A reader puts each key back in
// place of its fingerprint, and compacts the payload, to get the bytes the
// signature covers: indenting the file, or any change to its spaces, leaves
// it valid, but any other change does not.
func (e Envelope) Readable() ([]byte, error) {
	if !compact(e.Payload) {
		return nil, errors.New("only a compact JSON payload can be written readably")
	}
	if e.Key.IsZero() {
		return nil, errors.New("the envelope has no key")
	}
	block := map[string]string{e.Key.Fingerprint(): e.Key.String()}
	signed := e.Payload
	// A payload that already holds a fingerprint as a string keeps its keys
	// in place: it would not read back as signed.
	if !bytes.Contains(e.Payload, []byte(`"sha256:`)) {
		signed = keyToken.ReplaceAllFunc(e.Payload, func(token []byte) []byte {
			key, err := ParsePublicKey(string(token[1 : len(token)-1]))
			if err != nil {
				return token
			}
			block[key.Fingerprint()] = key.String()
			return []byte(`"` + key.Fingerprint() + `"`)
		})
	}
	// The payload is written as it is: escaping <, > or & for HTML would
	// change the bytes that were signed.
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(readable{Signed: signed, Key: e.Key.Fingerprint(), Signature: e.Signature, Keys: block})
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// UnmarshalJSON reads an envelope in either form: with the payload as JSON
// under "signed", its keys named by fingerprint if it has a block of keys,
// or in base64 under "payload".
func (e *Envelope) UnmarshalJSON(data []byte) error {
	var fields struct {
		Signed    json.RawMessage   `json:"signed"`
		Payload   []byte            `json:"payload"`
		Key       string            `json:"key"`
		Signature []byte            `json:"signature"`
		Keys      map[string]string `json:"keys"`
	}
	err := json.Unmarshal(data, &fields)
	if err != nil {
		return err
	}
	block := map[string]PublicKey{}
	for fingerprint, text := range fields.Keys {
		key, err := ParsePublicKey(text)
		if err != nil {
			return err
		}
		if key.Fingerprint() != fingerprint {
			return fmt.Errorf("the key under %s has fingerprint %s", fingerprint, key.Fingerprint())
		}
		block[fingerprint] = key
	}
	signer, found := block[fields.Key]
	if !found && fields.Key != "" {
		signer, err = ParsePublicKey(fields.Key)
		if err != nil {
			return fmt.Errorf("the envelope's key: %w", err)
		}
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
		for fingerprint, key := range block {
			payload = bytes.ReplaceAll(payload, []byte(`"`+fingerprint+`"`), []byte(`"`+key.String()+`"`))
		}
	}
	*e = Envelope{Payload: payload, Key: signer, Signature: fields.Signature}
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
	message := make([]byte, 0, int64(len(prefix))+1+int64(len(payload)))
	message = append(message, prefix...)
	message = append(message, '\n')
	return append(message, payload...), nil
}
