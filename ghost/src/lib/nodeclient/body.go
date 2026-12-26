package nodeclient

import (
	"bytes"
	"io"
	"os"
)

// FileBody is a request body that is a file between a head and a tail,
// read from the file as it is sent. It has a known length and can be read
// again from the start, so a request whose connection fails before it is
// sent can be retried.
type FileBody struct {
	io.Reader
	io.Closer
	length int64
	again  func() (io.ReadCloser, error)
}

// NewFileBody opens the file at path as a body between head and tail. The
// caller closes it.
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
