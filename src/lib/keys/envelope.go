package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Distinct prefixes prevent reusing signatures across payload types.
const (
	keyListPrefix = "ghostlinux key list v1"
	ReleasePrefix = "ghostlinux release v1"
	ChannelPrefix = "ghostlinux channel v1"
)

// Envelope identifies the signer and carries a signed payload. Standard JSON
// encodes the payload as base64. Readable embeds JSON with a separate key table.
// Both formats are accepted.
type Envelope struct {
	Payload   []byte    `json:"payload"`
	Key       PublicKey `json:"key"`
	Signature []byte    `json:"signature"`
}

// Key identifies the signer. Keys maps fingerprints to full keys.
type readable struct {
	Signed    json.RawMessage   `json:"signed"`
	Key       string            `json:"key"`
	Signature []byte            `json:"signature"`
	Keys      map[string]string `json:"keys"`
}

// Readable embeds JSON under "signed" and lists full keys under "keys". Readers
// restore keys from fingerprints and compact the payload to recover the signed
// bytes, so formatting changes preserve the signature.
func (e Envelope) Readable() ([]byte, error) {
	if !compact(e.Payload) {
		return nil, errors.New("only a compact JSON payload can be written readably")
	}
	if e.Key.IsZero() {
		return nil, errors.New("the envelope has no key")
	}
	block := map[string]string{e.Key.Fingerprint(): e.Key.String()}
	signed := e.Payload
	// Avoid substituting keys when a literal fingerprint would make decoding
	// ambiguous.
	if !bytes.Contains(e.Payload, []byte(`"sha256:`)) {
		// Only the CLI writes this format. Keep the regexp out of node startup.
		keyToken := regexp.MustCompile(`"(?:` + regexp.QuoteMeta(algEd25519) + `|` + regexp.QuoteMeta(algMLDSA65Ed25519) + `):[0-9a-f]+"`)
		signed = keyToken.ReplaceAllFunc(e.Payload, func(token []byte) []byte {
			key, err := ParsePublicKey(string(token[1 : len(token)-1]))
			if err != nil {
				return token
			}
			block[key.Fingerprint()] = key.String()
			return []byte(`"` + key.Fingerprint() + `"`)
		})
	}
	// HTML escaping would change the signed bytes.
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

// UnmarshalJSON accepts readable "signed" JSON or a base64 "payload".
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

// Open checks signer authorization before verifying the type-prefixed signature
// and returning the payload.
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

func signedBytes(prefix string, payload []byte) ([]byte, error) {
	if prefix == "" || strings.Contains(prefix, "\n") {
		return nil, errors.New("invalid signed type prefix")
	}
	message := make([]byte, 0, int64(len(prefix))+1+int64(len(payload)))
	message = append(message, prefix...)
	message = append(message, '\n')
	return append(message, payload...), nil
}
