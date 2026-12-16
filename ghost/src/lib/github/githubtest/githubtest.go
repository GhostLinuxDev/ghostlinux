// Package githubtest stands in for GitHub in tests: it holds the files CI
// builds for each tag, and the files published with each release, in memory.
package githubtest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GitHub holds releases and CI's builds in memory, in place of gh.
type GitHub struct {
	// Builds are CI's files for each tag: name to contents.
	Builds map[string]map[string][]byte
	// Releases are the published files of each release.
	Releases map[string]map[string][]byte
}

// New returns a GitHub with no builds and no releases.
func New() *GitHub {
	return &GitHub{Builds: map[string]map[string][]byte{}, Releases: map[string]map[string][]byte{}}
}

// CIRelease writes the build of tag into dir, as github.Releases does.
func (g *GitHub) CIRelease(tag, commit, dir string) error {
	files, ok := g.Builds[tag]
	if !ok {
		return fmt.Errorf("no CI build of %s", tag)
	}
	return WriteBuild(dir, files)
}

// Download writes the file name of release tag into dir, and reports false
// when there is none.
func (g *GitHub) Download(tag, name, dir string) (bool, error) {
	data, ok := g.Releases[tag][name]
	if !ok {
		return false, nil
	}
	return true, os.WriteFile(filepath.Join(dir, name), data, 0644)
}

// Publish adds files to release tag. Without replace, a file of the same
// name is refused.
func (g *GitHub) Publish(tag string, files []string, replace bool) error {
	if g.Releases[tag] == nil {
		g.Releases[tag] = map[string][]byte{}
	}
	for _, path := range files {
		name := filepath.Base(path)
		if _, ok := g.Releases[tag][name]; ok && !replace {
			return fmt.Errorf("release %s already has %s", tag, name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		g.Releases[tag][name] = data
	}
	return nil
}

// WriteBuild writes files as make release-hashes leaves them under
// dir: release/ and log/release-hashes.log.
func WriteBuild(dir string, files map[string][]byte) error {
	err := os.MkdirAll(filepath.Join(dir, "release"), 0755)
	if err == nil {
		err = os.MkdirAll(filepath.Join(dir, "log"), 0755)
	}
	if err != nil {
		return err
	}
	var log strings.Builder
	for _, name := range []string{"bzImage", "initramfs-node.cpio.gz", "gohost-linux-7.3.8.img", "ghost-linux-amd64"} {
		data, ok := files[name]
		if !ok {
			continue
		}
		err = os.WriteFile(filepath.Join(dir, "release", name), data, 0644)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&log, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	return os.WriteFile(filepath.Join(dir, "log", "release-hashes.log"), []byte(log.String()), 0644)
}
