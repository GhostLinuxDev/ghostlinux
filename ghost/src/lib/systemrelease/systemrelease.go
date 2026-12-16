// Package systemrelease is a release of GoHost's kernel and initramfs, which
// a node boots together: fetched from the project's releases and checked
// against their signed manifest, or built here by make image.
package systemrelease

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	// ManifestFile is a release's signed manifest, beside its files.
	ManifestFile = "manifest.json"
	// Kernel and Initramfs are a release's kernel and initramfs, which a
	// node boots, by their names in the release.
	Kernel    = "bzImage"
	Initramfs = "initramfs-node.cpio.gz"
)

// Host is where the project's releases are built and published:
// GitHub, through gh, as github.Releases does it. Tests replace it.
type Host interface {
	CIRelease(tag, commit, dir string) error
	Download(tag, name, dir string) (bool, error)
	Publish(tag string, files []string, replace bool) error
}

// File is a kernel or initramfs ghost upgrade sends: its path, contents
// and SHA-256.
type File struct {
	Path string
	Data []byte
	Hash string
}

// Pair is a kernel and initramfs, and the signed manifest that names
// them, which a node boots once together and keeps together.
type Pair struct {
	// Name is release 2026.12.4 or build local-3f2a9c81d0e4.
	Name              string
	Manifest          []byte
	Kernel, Initramfs File
}

// Fetch downloads into dir the kernel and initramfs of release
// version, and its manifest, and returns them once they match the manifest,
// which a key in the operator's list that may sign releases must have signed.
func Fetch(secrets string, version release.Version, host Host, dir string) (Pair, error) {
	keyring, err := keylist.Keyring(secrets)
	if err != nil {
		return Pair{}, err
	}
	tag := version.Tag()
	found, err := host.Download(tag, ManifestFile, dir)
	if err != nil {
		return Pair{}, err
	}
	if !found {
		return Pair{}, fmt.Errorf("release %s has no manifest; is it published?", version)
	}
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return Pair{}, err
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		return Pair{}, err
	}
	if manifest.Version != version {
		return Pair{}, fmt.Errorf("the manifest of release %s is of %s", version, manifest.Name())
	}
	own := GhostVersion()
	if own != "" {
		err = manifest.AllowsGhost(own)
		if err != nil {
			return Pair{}, err
		}
	}
	pair := Pair{Name: manifest.Name(), Manifest: data}
	for _, file := range []struct {
		name string
		into *File
	}{{Kernel, &pair.Kernel}, {Initramfs, &pair.Initramfs}} {
		found, err := host.Download(tag, file.name, dir)
		if err != nil {
			return Pair{}, err
		}
		if !found {
			return Pair{}, fmt.Errorf("release %s has no %s", version, file.name)
		}
		path := filepath.Join(dir, file.name)
		body, err := os.ReadFile(path)
		if err != nil {
			return Pair{}, err
		}
		err = manifest.Check(file.name, bytes.NewReader(body))
		if err != nil {
			return Pair{}, err
		}
		*file.into = File{Path: path, Data: body, Hash: release.HashFile(body)}
	}
	return pair, nil
}

// GhostVersion returns this ghost's version when it is a release of ghost,
// vMAJOR.MINOR.PATCH, and "" for a build between releases.
func GhostVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || strings.ContainsAny(strings.TrimPrefix(info.Main.Version, "v"), "-+") {
		return ""
	}
	if strings.Count(info.Main.Version, ".") != 2 || !strings.HasPrefix(info.Main.Version, "v") {
		return ""
	}
	return info.Main.Version
}

// BuiltFile returns the file at built, relative to the root of the Go module
// that dir is in.
func BuiltFile(dir, built string) (string, error) {
	for root := dir; ; root = filepath.Dir(root) {
		_, err := os.Stat(filepath.Join(root, "go.mod"))
		if err == nil {
			return filepath.Join(root, built), nil
		}
		if filepath.Dir(root) == root {
			return "", fmt.Errorf("no go.mod found above %s; name the files with --kernel and --initramfs", dir)
		}
	}
}
