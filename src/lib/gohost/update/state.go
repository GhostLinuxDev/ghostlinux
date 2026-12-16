package update

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// stateFile is what the client remembers, in its folder on the boot disk.
const stateFile = "state.json"

// State is what the client remembers between checks and boots.
type State struct {
	// Revisions is the last revision taken for each channel, so that an
	// older channel file is never taken again.
	Revisions map[string]uint64 `json:"revisions,omitempty"`
	// LastCheck is when the client last began a check that has ended, and
	// LastSuccess when it last got one it could take.
	LastCheck   time.Time `json:"last_check,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	// Failures counts the checks in a row that got no channel file.
	Failures int `json:"failures,omitempty"`
	// Newest is the release the channel named at the last check.
	Newest *release.Version `json:"newest,omitempty"`
	// Staged is a release downloaded and checked, waiting for the window.
	Staged *Staged `json:"staged,omitempty"`
	// Trying is the release the node restarted to boot once. It is cleared
	// at the next boot, which either runs it or fell back.
	Trying *Installed `json:"trying,omitempty"`
	// Installed is the release the node keeps booting, and the hashes of
	// its files, so that a file replaced since is seen.
	Installed *Installed `json:"installed,omitempty"`
	// Failed is the last release the node fell back from. It is not tried
	// again; a newer one is.
	Failed *release.Version `json:"failed,omitempty"`
}

// Staged is a release whose files are in the client's staged folder.
type Staged struct {
	Version release.Version `json:"version"`
	// Manifest is the SHA-256 of its manifest.json.
	Manifest string `json:"manifest"`
}

// Installed is a release on the boot disk, or a local build that ghost
// upgrade --local sent, which has a build name and no version.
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

// BootedRelease names the release or build the node booted, by the client's
// state in dir, for its apps: a release's version, such as 2026.12.6, or
// "build " and a local build's name. A node that tried a release, as
// tried says GRUB booted, names that one. It is empty for an image's own
// files, or when the state cannot be read. It reads the state before the
// app starts and Open checks it, and it does not hash the files, so that
// the app's start need not wait for that.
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

// writeFile puts data at path in one step, and syncs it and its folder, so
// that a restart leaves the old file or the new one.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".part-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	err = os.Rename(f.Name(), path)
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
