package nodeclient

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
)

// ReleaseFiles are a signed release: the path of its executable, which is
// read as it is uploaded and never held in memory, and its manifest and
// signature.
type ReleaseFiles struct {
	Binary              string
	Manifest, Signature []byte
}

// Upload sends a release to path, reading its executable from disk as it
// goes. The node checks the executable against the signed manifest, so one
// changed since reading it is refused there.
func (client *Client) Upload(ctx context.Context, path string, files ReleaseFiles) error {
	body, contentType, err := releaseBody(files)
	if err != nil {
		return fmt.Errorf("read signed artifact app: %w", err)
	}
	defer body.Close()
	return client.Request(ctx, http.MethodPut, path, contentType, body, nil)
}

// releaseBody returns the multipart body of a release upload and its
// content type. The signed manifest goes first, so a node can take the
// executable's limit from its max_release_mb before the executable arrives,
// and the executable is read from its file as the body is read.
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
