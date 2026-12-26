package nodeclient

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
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
	for _, file := range []struct {
		field, name string
		data        []byte
	}{{"manifest", "manifest.json", files.Manifest}, {"signature", "manifest.sig", files.Signature}} {
		part, err := writer.CreateFormFile(file.field, file.name)
		if err != nil {
			return nil, "", err
		}
		_, err = part.Write(file.data)
		if err != nil {
			return nil, "", err
		}
	}
	_, err := writer.CreateFormFile("app", "app")
	if err != nil {
		return nil, "", err
	}
	head := bytes.Clone(framing.Bytes())
	framing.Reset()
	err = writer.Close()
	if err != nil {
		return nil, "", err
	}
	tail := bytes.Clone(framing.Bytes())
	body, err := NewFileBody(files.Binary, head, tail)
	if err != nil {
		return nil, "", err
	}
	return body, writer.FormDataContentType(), nil
}
