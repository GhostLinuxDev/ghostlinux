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

// TestReadableKeyList checks that a key list written readably names its keys
// by fingerprint, holds them in full only in the block at the end, and
// reads back as signed, and that a key in the block that does not match its
// fingerprint, or a missing one, is refused.
func TestReadableKeyList(t *testing.T) {
	root := hybridKey(t, "r")
	deploy := edSigner("d")
	envelope, err := SignList(List{Name: "operator", Version: 1, Keys: []Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{ScopeRoot}},
		{Key: deploy.Public(), Label: "deploy", Scopes: DeployScopes},
	}}, root)
	if err != nil {
		t.Fatal(err)
	}
	data, err := envelope.Readable()
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	signedPart, block, _ := strings.Cut(text, `"keys": {`+"\n")
	if strings.Contains(signedPart, root.Public().String()) || strings.Contains(signedPart, deploy.Public().String()) {
		t.Fatalf("a full key is above the block of keys:\n%s", signedPart)
	}
	if !strings.Contains(signedPart, `"key": "`+root.Public().Fingerprint()+`"`) || strings.Count(block, root.Public().String()) != 1 || strings.Count(block, deploy.Public().String()) != 1 {
		t.Fatalf("keys not named by fingerprint and held once in the block:\n%s", text)
	}
	var read Envelope
	err = json.Unmarshal(data, &read)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.Payload, envelope.Payload) || !read.Key.Equal(root.Public()) {
		t.Fatal("did not read back the list as signed")
	}
	_, err = read.Open(KeyListPrefix, func(PublicKey) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	other := edSigner("o").Public().String()
	swapped := strings.Replace(text, deploy.Public().String(), other, 1)
	err = json.Unmarshal([]byte(swapped), &read)
	if err == nil {
		t.Fatal("took a key in the block that does not match its fingerprint")
	}
	var file map[string]any
	err = json.Unmarshal(data, &file)
	if err != nil {
		t.Fatal(err)
	}
	delete(file["keys"].(map[string]any), deploy.Public().Fingerprint())
	missing, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	err = json.Unmarshal(missing, &read)
	if err == nil {
		_, err = read.Open(KeyListPrefix, func(PublicKey) error { return nil })
	}
	if err == nil {
		t.Fatal("opened a list with a key missing from the block")
	}
}
