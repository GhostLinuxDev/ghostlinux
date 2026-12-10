package keys

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestReadableEnvelope checks that an envelope written readably shows what
// was signed, reads back in either form with its signature valid, keeps it
// when only its spaces change, and loses it on any other change.
func TestReadableEnvelope(t *testing.T) {
	signer := edSigner("r")
	envelope, err := Seal(KeyListPrefix, []byte(`{"name":"operator","version":1,"note":"<a&b>"}`), signer)
	if err != nil {
		t.Fatal(err)
	}
	trustAll := func(PublicKey) error { return nil }
	readableFile, err := envelope.Readable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readableFile), `"signed": {`) || !strings.Contains(string(readableFile), `"name": "operator"`) {
		t.Fatalf("not readable:\n%s", readableFile)
	}
	base64File, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(base64File), `"payload":"`) {
		t.Fatalf("encoding/json no longer writes the base64 form nodes read: %s", base64File)
	}
	respaced := bytes.ReplaceAll(readableFile, []byte("\n    "), []byte("\n\t\t "))
	for name, data := range map[string][]byte{"readable": readableFile, "base64": base64File, "respaced": respaced} {
		var read Envelope
		err = json.Unmarshal(data, &read)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		payload, err := read.Open(KeyListPrefix, trustAll)
		if err != nil || !bytes.Equal(payload, envelope.Payload) {
			t.Fatalf("%s: %q, %v", name, payload, err)
		}
	}

	var changed Envelope
	err = json.Unmarshal(bytes.Replace(readableFile, []byte(`"version": 1`), []byte(`"version": 2`), 1), &changed)
	if err != nil {
		t.Fatal(err)
	}
	_, err = changed.Open(KeyListPrefix, trustAll)
	if err == nil {
		t.Fatal("a changed list kept its signature")
	}
	both := bytes.Replace(readableFile, []byte(`"signed": {`), []byte(`"payload": "e30=", "signed": {`), 1)
	err = json.Unmarshal(both, &changed)
	if err == nil {
		t.Fatal("read an envelope with its payload twice")
	}
	_, err = Envelope{Payload: []byte(`{ "spaced": true }`)}.Readable()
	if err == nil {
		t.Fatal("wrote a payload readably that would not read back as signed")
	}
}
