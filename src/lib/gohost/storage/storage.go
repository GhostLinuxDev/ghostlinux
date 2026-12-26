// Package storage replaces files on the boot disk without exposing partial writes.
package storage

import (
	"cmp"
	"os"
	"path/filepath"
)

// Replace syncs a private temporary file and renames it over path. The
// caller must sync the directory. Pattern identifies abandoned writes at boot.
func Replace(path, pattern string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = WriteAndClose(f, data)
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// WriteFile replaces path and syncs the directory containing it.
func WriteFile(path, pattern string, data []byte) error {
	err := Replace(path, pattern, data)
	if err != nil {
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// SyncDir persists changes to the directory entries.
func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// WriteAndClose syncs data to an open file, then closes it even on failure.
// Callers choose creation flags and when to sync the containing directory.
func WriteAndClose(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return cmp.Or(err, f.Close())
}
