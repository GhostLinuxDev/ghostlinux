package deploy

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const (
	// volumeFile names the volume the running release keeps its data on. A
	// store with none has no volume.
	volumeFile = "volume"
	// stagedVolumeFile names the volume the next activation uses, which is
	// kept once that activation succeeds. It is empty for none.
	stagedVolumeFile = "volume.next"
)

// VolumeName returns the volume a new process of the store at root keeps
// its data on, or "" for none. A candidate gets the volume its deploy named.
// A restart of the running release, and a rollback, keep the volume it
// passed its health check with: the volume is the host's, not a release's.
func VolumeName(root string, candidate bool) (string, error) {
	names := []string{volumeFile}
	if candidate {
		names = []string{stagedVolumeFile, volumeFile}
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		volume := strings.TrimSpace(string(data))
		if volume != "" && !releaseID.MatchString(volume) {
			return "", fmt.Errorf("the store's %s file does not name a volume", name)
		}
		return volume, nil
	}
	return "", nil
}

// stageVolume records the volume the next activation uses, "" for none.
// The caller holds mu.
func (s *Server) stageVolume(volume string) error {
	return writeFileSynced(s.Root, stagedVolumeFile, []byte(volume))
}

// keepStagedVolume makes the staged volume the one restarts use. Call it
// once a release has passed its health check with that volume.
func (s *Server) keepStagedVolume() error {
	err := os.Rename(filepath.Join(s.Root, stagedVolumeFile), filepath.Join(s.Root, volumeFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(s.Root)
}

// dropStagedVolume deletes a staged volume, so that the next start uses the
// stored one. The caller holds mu.
func (s *Server) dropStagedVolume() error {
	err := os.Remove(filepath.Join(s.Root, stagedVolumeFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(s.Root)
}

// volumeReport is the volume the running release keeps its data on, for
// status: its name, and its size and free space in bytes once mounted.
type volumeReport struct {
	Name string `json:"name"`
	Size int64  `json:"size,omitempty"`
	Free int64  `json:"free,omitempty"`
}

// volume returns the store's volume for status, or nil for none.
func (s *Server) volume() *volumeReport {
	name, err := VolumeName(s.Root, false)
	if err != nil {
		log.Printf("GoHost deploy: read the volume of %s: %v", s.App, err)
		return nil
	}
	if name == "" {
		return nil
	}
	report := &volumeReport{Name: name}
	if s.VolumeSpace != nil {
		size, free, ok := s.VolumeSpace(name)
		if ok {
			report.Size, report.Free = size, free
		}
	}
	return report
}
