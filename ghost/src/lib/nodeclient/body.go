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
	path       string
	head, tail []byte
	length     int64
	file       *os.File
	reader     io.Reader
}

// NewFileBody opens the file at path as a body between head and tail. The
// caller closes it.
func NewFileBody(path string, head, tail []byte) (*FileBody, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	body := &FileBody{path: path, head: head, tail: tail, length: int64(len(head)) + info.Size() + int64(len(tail))}
	err = body.open()
	if err != nil {
		return nil, err
	}
	return body, nil
}

func (b *FileBody) open() error {
	file, err := os.Open(b.path)
	if err != nil {
		return err
	}
	b.file = file
	b.reader = io.MultiReader(bytes.NewReader(b.head), file, bytes.NewReader(b.tail))
	return nil
}

// Read reads the head, then the file, then the tail.
func (b *FileBody) Read(p []byte) (int, error) { return b.reader.Read(p) }

// Close closes the file.
func (b *FileBody) Close() error { return b.file.Close() }

// again returns a copy of the body to read from the start.
func (b *FileBody) again() (io.ReadCloser, error) {
	fresh := &FileBody{path: b.path, head: b.head, tail: b.tail, length: b.length}
	err := fresh.open()
	if err != nil {
		return nil, err
	}
	return fresh, nil
}
