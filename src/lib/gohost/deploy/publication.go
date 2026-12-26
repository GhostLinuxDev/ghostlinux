package deploy

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

const stagingPrefix = ".upload-"

// Caller holds mu. Keep at most two service or helper releases by dropping
// everything except the live release before upload.
func (s *Server) makeRoom() error {
	current, previous, err := s.selection()
	if errors.Is(err, fs.ErrNotExist) {
		current, previous, err = "", "", nil
	}
	if err != nil && s.running != "" {
		return err
	}
	live := s.running
	if live == "" {
		live = current
	}
	if previous != "" && previous != live {
		// The selection must not name a release that is gone.
		_, err = s.saveSelection([2]string{current})
		if err != nil {
			return err
		}
	}
	err = s.pruneReleases([2]string{live})
	if errors.Is(err, fs.ErrNotExist) {
		// The service's first release.
		return nil
	}
	return err
}

// Remove interrupted uploads only before accepting new ones.
func (s *Server) removeAbandonedUploads() error {
	releases := filepath.Join(s.Root, "releases")
	entries, err := os.ReadDir(releases)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), stagingPrefix) {
			continue
		}
		log.Printf("GoHost deploy: removing abandoned upload %s", entry.Name())
		failures = append(failures, os.RemoveAll(filepath.Join(releases, entry.Name())))
	}
	return errors.Join(failures...)
}

func (s *Server) stageRelease() (string, error) {
	releases := filepath.Join(s.Root, "releases")
	// A service's store is made with its first release.
	err := os.MkdirAll(releases, 0755)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(releases, stagingPrefix+"*")
	if err != nil {
		return "", err
	}
	err = os.Chmod(dir, 0755)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// Publish the executable, manifest and signature together by directory rename.
func (s *Server) publishRelease(id, dir string, files map[string][]byte) error {
	defer s.diskChanged()
	releases := filepath.Join(s.Root, "releases")
	for field, name := range map[string]string{"manifest": "manifest.json", "signature": "manifest.sig"} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		if err := storage.WriteAndClose(f, files[field]); err != nil {
			return err
		}
	}
	err := storage.SyncDir(dir)
	if err != nil {
		return err
	}
	final := filepath.Join(releases, id)
	// Remove the damaged copy so it cannot block publication.
	err = os.RemoveAll(final)
	if err != nil {
		return err
	}
	if err := os.Rename(dir, final); err != nil {
		return err
	}
	return storage.SyncDir(releases)
}
