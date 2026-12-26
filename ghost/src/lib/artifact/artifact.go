// Package artifact handles files built locally for deployment and release.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"syscall"
)

// HashFile returns the size of the file at path and its SHA-256, as hex.
func HashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	if err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(hash.Sum(nil)), nil
}

// Lock creates bin if necessary and locks the named file until the caller closes it.
func Lock(bin, name string, mode int) (*os.File, error) {
	err := os.MkdirAll(bin, 0755)
	if err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(bin, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(lock.Fd()), mode)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// Part is a file in an ordered multipart upload.
type Part struct {
	Field, Name string
	Data        []byte
}

// WriteParts writes files in order, leaving the writer open for streamed data.
func WriteParts(writer *multipart.Writer, files ...Part) error {
	for _, file := range files {
		part, err := writer.CreateFormFile(file.Field, file.Name)
		if err != nil {
			return err
		}
		_, err = part.Write(file.Data)
		if err != nil {
			return err
		}
	}
	return nil
}
