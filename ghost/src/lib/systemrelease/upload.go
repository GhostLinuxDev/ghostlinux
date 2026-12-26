package systemrelease

import (
	"bytes"
	"encoding/json"
	"mime/multipart"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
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
	err = artifact.WriteParts(writer,
		artifact.Part{Field: "manifest", Name: "manifest", Data: pair.Manifest},
		artifact.Part{Field: "kernel", Name: "kernel", Data: pair.Kernel.Data},
		artifact.Part{Field: "initramfs", Name: "initramfs", Data: pair.Initramfs.Data},
		artifact.Part{Field: "statement", Name: "statement", Data: signed},
	)
	if err != nil {
		return nil, "", err
	}
	return body, writer.FormDataContentType(), writer.Close()
}
