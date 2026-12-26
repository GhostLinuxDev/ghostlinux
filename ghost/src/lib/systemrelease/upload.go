package systemrelease

import (
	"bytes"
	"encoding/json"
	"mime/multipart"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// UploadBody signs the node's one-time request and packages both boot files
// and their manifest before the caller starts timing the restart.
func (pair Pair) UploadBody(secrets, nonce string) (*bytes.Buffer, string, error) {
	key, err := signing.Load(secrets)
	if err != nil {
		return nil, "", exit.Failed(err)
	}
	statement, err := intent.SignSystem(key, intent.System{Component: intent.ComponentRelease, SHA256: release.HashFile(pair.Manifest),
		Size: int64(len(pair.Manifest)), Nonce: nonce})
	if err != nil {
		return nil, "", err
	}
	signed, err := json.Marshal(statement)
	if err != nil {
		return nil, "", err
	}
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"manifest", pair.Manifest}, {"kernel", pair.Kernel.Data}, {"initramfs", pair.Initramfs.Data}, {"statement", signed}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			return nil, "", err
		}
		_, err = part.Write(field.data)
		if err != nil {
			return nil, "", err
		}
	}
	err = writer.Close()
	if err != nil {
		return nil, "", err
	}
	return body, writer.FormDataContentType(), nil
}
