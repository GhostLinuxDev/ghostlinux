package nodeclient

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
)

// ReleaseFiles pairs an executable path with its manifest and signature.
type ReleaseFiles struct {
	Binary              string
	Manifest, Signature []byte
}

// Upload streams the executable from disk. The node checks it against the signed
// manifest to detect changes.
func (client *Client) Upload(ctx context.Context, path string, files ReleaseFiles) error {
	body, contentType, err := releaseBody(files)
	if err != nil {
		return fmt.Errorf("read signed artifact app: %w", err)
	}
	defer body.Close()
	return client.Request(ctx, http.MethodPut, path, contentType, body, nil)
}

// Send the manifest first so the node can enforce max_release_mb while streaming
// the executable.
func releaseBody(files ReleaseFiles) (*FileBody, string, error) {
	var framing bytes.Buffer
	writer := multipart.NewWriter(&framing)
	err := artifact.WriteParts(writer,
		artifact.Part{Field: "manifest", Name: "manifest.json", Data: files.Manifest},
		artifact.Part{Field: "signature", Name: "manifest.sig", Data: files.Signature},
		artifact.Part{Field: "app", Name: "app"},
	)
	if err != nil {
		return nil, "", err
	}
	// The executable goes between the last part header and the closing boundary.
	offset := framing.Len()
	err = writer.Close()
	if err != nil {
		return nil, "", err
	}
	data := framing.Bytes()
	body, err := NewFileBody(files.Binary, data[:offset], data[offset:])
	return body, writer.FormDataContentType(), err
}
