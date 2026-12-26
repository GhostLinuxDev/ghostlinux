package systemrelease

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	releaseOutput = "output/release"
	// CI and local builds use one SHA-256 and filename per line.
	releaseHashesLog = "output/log/release-hashes.log"
)

// Include only node files in the manifest. CLI binaries ship with v tags.
func isNodeFile(name string) bool {
	return name == Kernel || name == Initramfs || (strings.HasPrefix(name, "gohost-linux-") && strings.HasSuffix(name, ".img") && !isPrivateFile(name))
}

// Never publish private images or boot files containing the operator's list.
func isPrivateFile(name string) bool {
	return name == "initramfs-keys.cpio.gz" || (strings.HasPrefix(name, "gohost-linux-") && strings.HasSuffix(name, "-keys.img"))
}

func checkNoPrivateFiles(files []release.File) error {
	for _, file := range files {
		if isPrivateFile(file.Name) {
			return fmt.Errorf("the release holds %s, which carries the key list: a release holds only the image with no keys", file.Name)
		}
	}
	return nil
}

// Verify requires a signed tag on main and a clean tracked tree. It prompts for
// untrusted commits since the last release, fetches CI artifacts before building
// and signs only matching output. Build in place to reuse caches, then restore the
// original branch or commit.
func Verify(root, secrets string, version release.Version, oldestGhost string, build func() error, host Host, out io.Writer) error {
	tag := version.Tag()
	commit, err := repo.Git(root, "rev-parse", "--verify", "--quiet", tag+"^{commit}")
	if err != nil {
		return fmt.Errorf("there is no tag %s", tag)
	}
	commit = strings.TrimSpace(commit)
	head, err := repo.Git(root, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	head = strings.TrimSpace(head)
	changed, err := repo.Git(root, "status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return err
	}
	if strings.TrimSpace(changed) != "" {
		return errors.New("the checkout has uncommitted changes")
	}
	err = repo.CheckSource(root, version, commit)
	if err != nil {
		return err
	}
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	if oldestGhost == "" {
		described, err := repo.Git(root, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", tag)
		if err != nil {
			return errors.New("no v tag comes before the release; name the oldest ghost it takes with --ghost")
		}
		oldestGhost = strings.TrimSpace(described)
	}

	ci, err := os.MkdirTemp("", "ghost-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(ci)
	err = host.CIRelease(tag, commit, ci)
	if err != nil {
		return err
	}
	built, err := readReleaseHashes(filepath.Join(ci, "log", "release-hashes.log"), filepath.Join(ci, "release"))
	if err != nil {
		return fmt.Errorf("CI's build: %w", err)
	}
	err = repo.ReviewCommits(root, version, commit, out)
	if err != nil {
		return err
	}
	err = repo.BuildAtTag(root, tag, commit, head, build, out)
	if err != nil {
		return err
	}
	local, err := readReleaseHashes(filepath.Join(root, releaseHashesLog), filepath.Join(root, releaseOutput))
	if err != nil {
		return fmt.Errorf("the local build: %w", err)
	}
	err = sameHashes(local, built)
	if err != nil {
		return err
	}
	err = checkNoPrivateFiles(local)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "The %d files built here match CI's build of %s.\n", len(local), tag)

	manifest := release.Manifest{Version: version, Ghost: oldestGhost}
	for _, file := range local {
		if isNodeFile(file.Name) {
			manifest.Files = append(manifest.Files, file)
		}
	}
	data, err := release.SignManifest(manifest, signer)
	if err != nil {
		return err
	}
	_, err = release.OpenManifest(data, keyring)
	if err != nil {
		return err
	}
	path := filepath.Join(root, releaseOutput, ManifestFile)
	err = os.WriteFile(path, append(data, '\n'), 0644)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed the manifest of release %s, for ghost %s or later.\n", version, oldestGhost)
	fmt.Fprintf(out, "  Key:      %s\n", signer.Public().Fingerprint())
	fmt.Fprintf(out, "  Manifest: %s\n", filepath.Join(releaseOutput, ManifestFile))
	fmt.Fprintf(out, "\nRelease verified, publish with: ghost release publish %s\n", version)
	return nil
}

// Verify files against the release-hashes log and preserve log order.
func readReleaseHashes(log, dir string) ([]release.File, error) {
	data, err := os.ReadFile(log)
	if err != nil {
		return nil, err
	}
	var files []release.File
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		hash, name, ok := strings.Cut(strings.TrimSpace(lines.Text()), "  ")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name != filepath.Base(name) || slices.ContainsFunc(files, func(f release.File) bool { return f.Name == name }) {
			return nil, fmt.Errorf("%s names %q", log, name)
		}
		path := filepath.Join(dir, name)
		size, sum, err := artifact.HashFile(path)
		if err != nil {
			return nil, err
		}
		if sum != hash {
			return nil, fmt.Errorf("%s is not the file %s names; it changed since that build", path, log)
		}
		files = append(files, release.File{Name: name, SHA256: hash, Size: size})
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s names no files", log)
	}
	return files, nil
}

// sameHashes compares file sets and hashes.
func sameHashes(local, ci []release.File) error {
	var differ []string
	for _, file := range local {
		i := slices.IndexFunc(ci, func(f release.File) bool { return f.Name == file.Name })
		switch {
		case i < 0:
			differ = append(differ, file.Name+" is not in CI's build")
		case ci[i].SHA256 != file.SHA256:
			differ = append(differ, fmt.Sprintf("%s is %.12s here and %.12s in CI", file.Name, file.SHA256, ci[i].SHA256))
		}
	}
	for _, file := range ci {
		if !slices.ContainsFunc(local, func(f release.File) bool { return f.Name == file.Name }) {
			differ = append(differ, file.Name+" is only in CI's build")
		}
	}
	if len(differ) != 0 {
		return fmt.Errorf("the build here does not match CI's, so nothing was signed: %s", strings.Join(differ, "; "))
	}
	return nil
}
