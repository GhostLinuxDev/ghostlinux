package deploy

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

const (
	maxConfig = 64 << 10
	// configFile is what the running service was started with.
	configFile = "config"
	// stagedConfigFile is a newer config, used by the next activation and kept
	// once that activation succeeds.
	stagedConfigFile = "config.next"
)

// ConfigPath returns the config file for a new process, or "" when there is
// none. A candidate gets a staged config. A restart of the running release
// keeps the config it passed its health check with.
func ConfigPath(root string, candidate bool) string {
	names := []string{configFile}
	if candidate {
		names = []string{stagedConfigFile, configFile}
	}
	for _, name := range names {
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err == nil && info.Mode().IsRegular() {
			return path
		}
	}
	return ""
}

// putConfig stages the service's config. The config takes effect with the
// next activation, so a config that stops the service starting is rejected
// like a bad release.
func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	err := s.requireClient(r, keys.ScopeDeploy)
	if err != nil {
		fail(w, 403, "key", err.Error())
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfig))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "too_large", "config exceeds 64 KiB")
		} else {
			fail(w, 400, "config", "could not read config")
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.App == "" {
		failNotSetUp(w)
		return
	}
	if s.result.State == "activating" {
		fail(w, 409, "activation_busy", "a release is being activated")
		return
	}
	err = s.stageConfig(data)
	if err != nil {
		fail(w, 500, "storage", "could not store config")
		return
	}
	writeJSON(w, 200, map[string]bool{"pending": s.configPending()})
}

// stageConfig stores data as the staged config, or clears the staged config
// when data is what the service already runs with.
func (s *Server) stageConfig(data []byte) error {
	staged := filepath.Join(s.Root, stagedConfigFile)
	current, err := os.ReadFile(filepath.Join(s.Root, configFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// A service started without a config file has an empty config.
	if bytes.Equal(current, data) {
		err = os.Remove(staged)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return storage.SyncDir(s.Root)
	}
	return WriteFileSynced(s.Root, stagedConfigFile, data)
}

// configPending reports whether a staged config is waiting for an activation.
func (s *Server) configPending() bool {
	return ConfigPath(s.Root, true) == filepath.Join(s.Root, stagedConfigFile)
}

// keepStaged promotes a pending config or volume after a successful start.
func (s *Server) keepStaged(staged, current string) error {
	err := os.Rename(filepath.Join(s.Root, staged), filepath.Join(s.Root, current))
	if staged == stagedVolumeFile && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return storage.SyncDir(s.Root)
}

// dropStaged clears a pending change before reverting a release.
func (s *Server) dropStaged(name string) error {
	err := os.Remove(filepath.Join(s.Root, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return storage.SyncDir(s.Root)
}

// WriteFileSynced replaces a private file and syncs its directory.
func WriteFileSynced(dir, name string, data []byte) error {
	return storage.WriteFile(filepath.Join(dir, name), "."+name+"-*", data)
}
