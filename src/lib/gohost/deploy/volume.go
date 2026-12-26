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
)

const (
	volumeFile = "volume"
	// Promote the staged volume on success. Empty means no volume.
	stagedVolumeFile = "volume.next"
)

// VolumeName uses the deploy's volume for candidates or "" for none. Restarts and
// rollbacks retain the host's last healthy volume.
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
		if volume != "" && !apprelease.ValidName(volume) {
			return "", fmt.Errorf("the store's %s file does not name a volume", name)
		}
		return volume, nil
	}
	return "", nil
}

// Caller holds mu. Stage "" to detach the volume.
func (s *Server) stageVolume(volume string) error {
	return WriteFileSynced(s.Root, stagedVolumeFile, []byte(volume))
}

// Report mounted capacity and free space in bytes.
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
	return &volumeReport{Name: name}
}
