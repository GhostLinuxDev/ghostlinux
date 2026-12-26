package nodeclient

import (
	"bytes"
	"io"
	"os"
)

// FileBody streams a file between a header and trailer with a known length and
// supports replay for retries.
type FileBody struct {
	io.Reader
	io.Closer
	length int64
	again  func() (io.ReadCloser, error)
}

// NewFileBody opens path between head and tail. The caller must close it.
func NewFileBody(path string, head, tail []byte) (*FileBody, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &FileBody{
		Reader: io.MultiReader(bytes.NewReader(head), file, bytes.NewReader(tail)),
		Closer: file,
		length: int64(len(head)) + info.Size() + int64(len(tail)),
		again: func() (io.ReadCloser, error) {
			fresh, err := NewFileBody(path, head, tail)
			if err != nil {
				return nil, err
			}
			return fresh, nil
		},
	}, nil
}
