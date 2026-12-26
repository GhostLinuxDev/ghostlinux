package deploy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

// Limit each field under a shared deadline. The before callback can adjust limits
// or reject the manifest using earlier fields. Stream disk fields to files.
type fieldLimits struct {
	sizes   map[string]int64
	timeout time.Duration
	before  func(name string, files map[string][]byte) error
	disk    map[string]*diskField
}

// readFields records the streamed field's size and hex SHA-256.
type diskField struct {
	path   string
	mode   os.FileMode
	size   int64
	sha256 string
}

// Distinguish local disk errors from invalid client input.
type writeFailure struct{ error }

// failingWriter marks the failures of w as writeFailures.
type failingWriter struct{ w io.Writer }

func (f failingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		return n, writeFailure{err}
	}
	return n, nil
}

// Read one extra byte to detect oversized fields.
func readToDisk(part io.Reader, field *diskField, limit int64) (int64, error) {
	f, err := os.OpenFile(field.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, field.mode)
	if err != nil {
		return 0, writeFailure{err}
	}
	hash := sha256.New()
	read, err := io.Copy(io.MultiWriter(failingWriter{f}, hash), io.LimitReader(part, limit+1))
	if err != nil {
		f.Close()
		return read, err
	}
	if err := cmp.Or(f.Sync(), f.Close()); err != nil {
		return read, writeFailure{err}
	}
	field.size, field.sha256 = read, hex.EncodeToString(hash.Sum(nil))
	return read, nil
}

// Reject unknown, repeated or oversized parts and send the HTTP error on failure.
// Callers must check required fields by presence since disk fields have nil
// values.
func readFields(w http.ResponseWriter, r *http.Request, limits *fieldLimits) (map[string][]byte, bool) {
	parts, err := r.MultipartReader()
	if err != nil {
		fail(w, 400, "multipart", "expected a multipart release")
		return nil, false
	}
	files := map[string][]byte{}
	seen := map[string]bool{}
	for {
		part, err := parts.NextPart()
		if errors.Is(err, io.EOF) {
			return files, true
		}
		if err != nil {
			invalidUpload(w, err, limits.timeout)
			return nil, false
		}
		name := part.FormName()
		_, known := limits.sizes[name]
		if !known || seen[name] {
			fail(w, 400, "multipart", "unexpected or duplicate release field")
			return nil, false
		}
		seen[name] = true
		if limits.before != nil {
			err = limits.before(name, files)
			if err != nil {
				fail(w, 400, "manifest", err.Error())
				return nil, false
			}
		}
		limit := limits.sizes[name]
		field := limits.disk[name]
		if field != nil {
			read, err := readToDisk(part, field, limit)
			var failure writeFailure
			if errors.As(err, &failure) {
				log.Printf("GoHost deploy: write upload field %s: %v", name, err)
				fail(w, 500, "storage", "could not stage release")
				return nil, false
			}
			if err != nil {
				invalidUpload(w, err, limits.timeout)
				return nil, false
			}
			if read > limit {
				fail(w, 413, "too_large", "release field exceeds the size limit")
				return nil, false
			}
			// It arrived, and its contents are on the disk.
			files[name] = nil
			continue
		}
		data, err := io.ReadAll(io.LimitReader(part, limit+1))
		if err != nil {
			invalidUpload(w, err, limits.timeout)
			return nil, false
		}
		if int64(len(data)) > limit {
			fail(w, 413, "too_large", "release field exceeds the size limit")
			return nil, false
		}
		files[name] = data
	}
}

// Allow time to store the upload and respond.
func extendUploadDeadlines(w http.ResponseWriter, timeout time.Duration) {
	control := http.NewResponseController(w)
	deadline := time.Now().Add(timeout)
	err := control.SetReadDeadline(deadline)
	if err != nil {
		log.Printf("GoHost deploy: extend upload read deadline: %v", err)
	}
	err = control.SetWriteDeadline(deadline.Add(15 * time.Second))
	if err != nil {
		log.Printf("GoHost deploy: extend upload write deadline: %v", err)
	}
}

func invalidUpload(w http.ResponseWriter, err error, timeout time.Duration) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, 413, "too_large", "upload exceeds the size limit")
		return
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		fail(w, 408, "upload_timeout", fmt.Sprintf("upload did not finish within %s", timeout))
		return
	}
	fail(w, 400, "multipart", "could not read release fields")
}
