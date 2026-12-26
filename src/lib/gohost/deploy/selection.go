package deploy

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

// ErrNoRelease means the store has no selection, as on a new node before its
// first deploy.
var ErrNoRelease = errors.New("no release has been deployed")

// Selected returns the release to start at boot from the store at root. It
// returns an error if the selection or that release is unusable, along with
// the release ID when the selection names one.
func Selected(root string) (string, error) {
	store := &Server{Root: root}
	current, _, err := store.selection()
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoRelease
	}
	if err != nil {
		return "", fmt.Errorf("read release selection: %w", err)
	}
	err = store.checkReleaseLayout(current)
	if err != nil {
		return current, fmt.Errorf("selected release %s: %w", current, err)
	}
	return current, nil
}

// selection reads the current release and the previous one, which is empty
// before a second activation.
func (s *Server) selection() (string, string, error) {
	data, err := os.ReadFile(filepath.Join(s.Root, "selection"))
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 3 || lines[2] != "" || !apprelease.ValidName(lines[0]) || lines[1] != "" && !apprelease.ValidName(lines[1]) {
		return "", "", fmt.Errorf("invalid release selection in %s. Deploy a release to repair the selection", filepath.Join(s.Root, "selection"))
	}
	return lines[0], lines[1], nil
}

// checkReleaseLayout checks only the directory and executable mode.
// Trust.Release checks the signed contents before the executable runs.
func (s *Server) checkReleaseLayout(id string) error {
	if !apprelease.ValidName(id) {
		return errors.New("invalid release ID")
	}
	dir := filepath.Join(s.Root, "releases", id)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("release directory is unavailable at %s. Upload the release again or roll back", dir)
	}
	info, err = os.Lstat(filepath.Join(dir, "app"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("release executable is unavailable at %s. Upload the release again or roll back", filepath.Join(dir, "app"))
	}
	return nil
}

// retainedReleases keeps the release being activated and the most recent
// other release from history, which becomes the rollback target.
func retainedReleases(active string, history ...string) [2]string {
	keep := [2]string{active}
	for _, id := range history {
		if id != "" && id != active {
			keep[1] = id
			break
		}
	}
	return keep
}

func (s *Server) pruneReleases(keep [2]string) error {
	defer s.diskChanged()
	root := filepath.Join(s.Root, "releases")
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		id := entry.Name()
		// The ID check leaves upload staging alone.
		if !entry.IsDir() || id == keep[0] || id == keep[1] || !apprelease.ValidName(id) {
			continue
		}
		failures = append(failures, os.RemoveAll(filepath.Join(root, id)))
	}
	return errors.Join(append(failures, storage.SyncDir(root))...)
}

func (s *Server) saveSelection(keep [2]string) (bool, error) {
	data := []byte(keep[0] + "\n" + keep[1] + "\n")
	err := storage.Replace(filepath.Join(s.Root, "selection"), ".selection-*", data)
	if err != nil {
		return false, err
	}
	// The selection has already changed after rename. Keep the live choice
	// consistent with it even if the final directory sync reports an error.
	if err := storage.SyncDir(s.Root); err != nil {
		log.Printf("GoHost deploy: sync release selection: %v", err)
		return false, nil
	}
	return true, nil
}
