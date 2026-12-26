package systemrelease

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// Publish uploads files and the signed manifest before updating the channel so
// nodes never see an incomplete release.
func Publish(root, secrets string, version release.Version, channel string, host Host, out io.Writer) error {
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, releaseOutput)
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no signed manifest in %s; run ghost release verify %s", releaseOutput, version)
	}
	if err != nil {
		return err
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		return err
	}
	if manifest.Version != version {
		return fmt.Errorf("the manifest in %s is of release %s, not %s", releaseOutput, manifest.Version, version)
	}
	var files []string
	for _, file := range manifest.Files {
		path := filepath.Join(dir, file.Name)
		err = checkFile(manifest, file.Name, path)
		if err != nil {
			return err
		}
		files = append(files, path)
	}
	files = append(files, filepath.Join(dir, ManifestFile))
	err = host.Publish(version.Tag(), files, false)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Published release %s: %d files and its manifest.\n", version, len(manifest.Files))
	return moveChannel(channel, version, release.HashFile(data), signer, keyring, host, out)
}

// Promote points a channel at a published release, including older versions.
func Promote(secrets, channel string, version release.Version, host Host, out io.Writer) error {
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ghost-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	data, manifest, err := fetchManifest(host, dir, version, keyring)
	if err != nil {
		return err
	}
	if manifest == nil {
		return fmt.Errorf("release %s has no manifest; publish it first", version)
	}
	return moveChannel(channel, version, release.HashFile(data), signer, keyring, host, out)
}

// moveChannel signs and publishes the next channel revision.
func moveChannel(channel string, version release.Version, manifest string, signer keys.Signer, keyring *keys.Keyring, host Host, out io.Writer) error {
	dir, err := os.MkdirTemp("", "ghost-channel-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	name := channel + ".json"
	current, err := ReadChannel(host, dir, channel, keyring)
	if err != nil {
		return err
	}
	var last release.Channel
	if current != nil {
		last = *current
	}
	next := release.Channel{Channel: channel, Revision: last.Revision + 1, Version: version, Manifest: manifest}
	data, err := release.SignChannel(next, signer)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "next", name)
	err = os.MkdirAll(filepath.Dir(path), 0700)
	if err != nil {
		return err
	}
	err = os.WriteFile(path, append(data, '\n'), 0644)
	if err != nil {
		return err
	}
	err = host.Publish(github.ChannelsRelease, []string{path}, true)
	if err != nil {
		return err
	}
	if current != nil && version.Compare(last.Version) < 0 {
		fmt.Fprintf(out, "Moved the %s channel back from %s to %s, as revision %d.\n", channel, last.Version, version, next.Revision)
	} else {
		fmt.Fprintf(out, "The %s channel names %s, as revision %d.\n", channel, version, next.Revision)
	}
	return nil
}

// Check release scope before returning the signer and keyring.
func releaseSigner(secrets string) (keys.Signer, *keys.Keyring, error) {
	err := keylist.CheckReleaseKey(secrets)
	if err != nil {
		return nil, nil, err
	}
	keyring, err := keylist.Keyring(secrets)
	if err != nil {
		return nil, nil, err
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		return nil, nil, err
	}
	return keys.Ed25519Signer(deploy), keyring, nil
}

// checkFile returns nil if the file at path is the one manifest names name.
func checkFile(manifest *release.Manifest, name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return manifest.Check(name, f)
}

// ReadChannel verifies the downloaded channel and returns nil if absent.
func ReadChannel(host Host, dir, channel string, keyring *keys.Keyring) (*release.Channel, error) {
	name := channel + ".json"
	found, err := host.Download(github.ChannelsRelease, name, dir)
	if err != nil {
		return nil, exit.Failed(err)
	}
	if !found {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	current, err := release.OpenChannel(data, keyring)
	if err != nil {
		return nil, exit.Failed(fmt.Errorf("the published %s: %w", name, err))
	}
	if current.Channel != channel {
		return nil, exit.Failed(fmt.Errorf("the published %s is for the %s channel", name, current.Channel))
	}
	return current, nil
}
