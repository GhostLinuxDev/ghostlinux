package update

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// stateFile is what the client remembers, in its folder on the boot disk.
const stateFile = "state.json"

// State is what the client remembers between checks and boots.
type State struct {
	// Revisions tracks the latest accepted revision per channel.
	Revisions map[string]uint64 `json:"revisions,omitempty"`
	// LastCheck records the start of the last completed check. LastSuccess
	// tracks accepted responses.
	LastCheck   time.Time `json:"last_check,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	// Failures counts the checks in a row that got no channel file.
	Failures int `json:"failures,omitempty"`
	// Newest is the release the channel named at the last check.
	Newest *release.Version `json:"newest,omitempty"`
	// Staged is a release downloaded and checked, waiting for the window.
	Staged *Staged `json:"staged,omitempty"`
	// Clear Trying at the next boot, even on fallback.
	Trying *Installed `json:"trying,omitempty"`
	// Installed includes hashes to detect replaced boot files.
	Installed *Installed `json:"installed,omitempty"`
	// Skip Failed until a newer release arrives.
	Failed *release.Version `json:"failed,omitempty"`
}

// Staged is a release whose files are in the client's staged folder.
type Staged struct {
	Version release.Version `json:"version"`
	// Manifest is the SHA-256 of its manifest.json.
	Manifest string `json:"manifest"`
}

// Installed identifies a release or an unversioned local build on disk.
type Installed struct {
	Version   release.Version `json:"version,omitzero"`
	Build     string          `json:"build,omitempty"`
	Kernel    string          `json:"kernel"`
	Initramfs string          `json:"initramfs"`
}

// name names the release or build for a person to read.
func (i Installed) name() string {
	if i.Build != "" {
		return "build " + i.Build
	}
	return "release " + i.Version.String()
}

// attributes are the release or build, for an event.
func (i Installed) attributes() map[string]any {
	if i.Build != "" {
		return map[string]any{"build": i.Build}
	}
	return map[string]any{"version": i.Version.String()}
}

// BootedRelease names the current or trial version, or "build " plus its local
// name. Image boots and unreadable state return "". Defer hashing to Open so apps
// can start promptly.
func BootedRelease(dir string, tried bool) string {
	state, err := loadState(dir)
	if err != nil {
		return ""
	}
	booted := state.Installed
	if tried {
		booted = state.Trying
	}
	switch {
	case booted == nil:
		return ""
	case booted.Build != "":
		return "build " + booted.Build
	case booted.Version.IsZero():
		return ""
	default:
		return booted.Version.String()
	}
}

func loadState(dir string) (State, error) {
	var state State
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	return state, err
}

func saveState(dir string, state State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, stateFile), data)
}

func writeFile(path string, data []byte) error {
	return storage.WriteFile(path, ".part-*", data)
}
