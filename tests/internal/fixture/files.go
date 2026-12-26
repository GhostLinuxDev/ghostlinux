// Package fixture prepares disposable files for the GoHost integration checks.
package fixture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// Workspace keeps build inputs inside the Go module and logs outside the
// temporary directory so they survive a failed check.
type Workspace struct {
	Dir string
	Log *os.File
}

func NewWorkspace(logPath string) (*Workspace, error) {
	root, err := filepath.Abs("output/tmp")
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{root, filepath.Dir(logPath)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
	}
	log, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	prefix := strings.TrimSuffix(filepath.Base(logPath), ".log")
	dir, err := os.MkdirTemp(root, prefix+"-")
	if err != nil {
		log.Close()
		return nil, err
	}
	return &Workspace{Dir: dir, Log: log}, nil
}

func (w *Workspace) Close() error {
	return errors.Join(w.Log.Close(), os.RemoveAll(w.Dir))
}

// CopyFile creates a private copy and never overwrites an existing file.
func CopyFile(to, from string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close())
}

// DiskSize gives the node room to grow its partition and deploy releases.
const DiskSize = 128 << 20

// CopyDisk makes a writable disk for one test node.
func CopyDisk(to, from string) error {
	if err := CopyFile(to, from); err != nil {
		return err
	}
	return os.Truncate(to, DiskSize)
}

// CopyCredentials copies only the operator's deploy key and the signed
// list used to build the private image. Never copy the operator's roots.
func CopyCredentials(to, keyList string) error {
	credentials, err := operator.Dir()
	if err != nil {
		return err
	}
	for _, dir := range []string{"deploy", "keys"} {
		if err := os.MkdirAll(filepath.Join(to, dir), 0700); err != nil {
			return err
		}
	}
	if err := CopyFile(filepath.Join(to, "deploy", "key"), filepath.Join(credentials, "deploy", "key")); err != nil {
		return fmt.Errorf("copy deploy key: %w", err)
	}
	if err := CopyFile(filepath.Join(to, "keys", "operator.json"), keyList); err != nil {
		return fmt.Errorf("copy key list: %w", err)
	}
	return nil
}

// CopySource copies the app's top-level Go sources and any named fixtures.
// Start with an empty secrets directory, never the app's own configuration.
func CopySource(to, from string, others ...string) error {
	if err := os.MkdirAll(filepath.Join(to, "secrets"), 0700); err != nil {
		return err
	}
	sources, err := filepath.Glob(filepath.Join(from, "*.go"))
	if err != nil {
		return err
	}
	for _, other := range others {
		sources = append(sources, filepath.Join(from, other))
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		relative, err := filepath.Rel(from, source)
		if err != nil {
			return err
		}
		target := filepath.Join(to, relative)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := CopyFile(target, source); err != nil {
			return err
		}
	}
	return nil
}
