// Package systemrelease manages signed kernel and initramfs pairs.
package systemrelease

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	// ManifestFile is a release's signed manifest, beside its files.
	ManifestFile = "manifest.json"
	Kernel       = "bzImage"
	Initramfs    = "initramfs-node.cpio.gz"
)

// Host abstracts CI artifacts and release publishing for tests.
type Host interface {
	CIRelease(tag, commit, dir string) error
	Download(tag, name, dir string) (bool, error)
	Publish(tag string, files []string, replace bool) error
}

// File holds a boot file's path, contents and SHA-256.
type File struct {
	Path string
	Data []byte
	Hash string
}

// Pair binds both boot files to the signed manifest for one boot.
type Pair struct {
	// Name is release 2026.12.4 or build local-3f2a9c81d0e4.
	Name              string
	Manifest          []byte
	Kernel, Initramfs File
}

// fetchManifest preserves signed bytes for the channel hash and returns nil for a
// missing manifest.
func fetchManifest(host Host, dir string, version release.Version, keyring *keys.Keyring) ([]byte, *release.Manifest, error) {
	found, err := host.Download(version.Tag(), ManifestFile, dir)
	if err != nil || !found {
		return nil, nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, nil, err
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		return nil, nil, err
	}
	if manifest.Version != version {
		return nil, nil, fmt.Errorf("the manifest of release %s is of %s", version, manifest.Name())
	}
	return data, manifest, nil
}

// Fetch downloads both boot files into dir and verifies them against a manifest
// signed by an authorized release key.
func Fetch(secrets string, version release.Version, host Host, dir string) (Pair, error) {
	keyring, err := keylist.Keyring(secrets)
	if err != nil {
		return Pair{}, err
	}
	data, manifest, err := fetchManifest(host, dir, version, keyring)
	if err != nil {
		return Pair{}, err
	}
	if manifest == nil {
		return Pair{}, fmt.Errorf("release %s has no manifest; is it published?", version)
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
		found, err := host.Download(version.Tag(), file.name, dir)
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

// GhostVersion returns vMAJOR.MINOR.PATCH or "" between releases.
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

// BuiltFile resolves built relative to dir's module root.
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
