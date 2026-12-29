// Upgrade a verified, published keyless disk to the working tree.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// Pick by release number, not by tag date or lexicographic order.
func chooseRelease(tags, requested string) (string, error) {
	var newest release.Version
	for tag := range strings.FieldsSeq(tags) {
		if requested != "" && requested != tag {
			continue
		}
		v, err := release.ParseVersion(strings.TrimPrefix(tag, "r"))
		if err == nil && v.Tag() == tag && v.Compare(newest) > 0 {
			newest = v
		}
	}
	if newest.IsZero() {
		if requested != "" {
			return "", fmt.Errorf("no GoHost release tag %q reachable from HEAD. Check PREVIOUS_RELEASE and the local tags", requested)
		}
		return "", errors.New("no local GoHost release tags reachable from HEAD. Fetch the release tags and history before running make check-previous")
	}
	return newest.Tag(), nil
}

func previousTag(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "tag", "--merged", "HEAD", "--list", "r[0-9]*")
	cmd.Stderr = os.Stderr
	tags, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("list release tags: %w", err)
	}
	return chooseRelease(string(tags), os.Getenv("PREVIOUS_RELEASE"))
}

// Public Ed25519 verification key for the Ghost Linux release feed. Update
// this pin on signer rotation. Never load an operator key or trust a key
// supplied by the download itself.
const releasePublicKey = "44524ab164d49686d18d8e9a9125fee3a974ddcd07bbb2c7cce2a0e53d1483bc"

func (r *runner) previous(ctx context.Context, tag string, currentReady bool) error {
	log := io.MultiWriter(os.Stdout, r.Log)
	fmt.Fprintln(log, "Verifying the published keyless disk for", tag)
	pub, err := hex.DecodeString(releasePublicKey)
	if err != nil {
		return err
	}
	keyring, err := keys.NewKeyring([]ed25519.PublicKey{pub}, nil, nil)
	if err != nil {
		return err
	}
	cache, err := filepath.Abs(filepath.Join("output", "check-previous", tag))
	if err != nil {
		return err
	}
	disk, err := releaseDisk(ctx, updates.DefaultUpstream, tag, cache, keyring)
	if err != nil {
		return err
	}
	fmt.Fprintln(log, "Verified", disk)
	if !currentReady {
		if err := r.run(ctx, r.Dir, "make", "--silent", "build", "NODE_RELEASE=", "NODE_LIST="); err != nil {
			return err
		}
	}
	if err := r.seedImage(ctx, disk, nil); err != nil {
		return err
	}
	return r.run(ctx, r.Dir, "go", "run", "./tests/check-deploy", "-check", "previous", "output/qemu/node-keys.img")
}

var keylessImage = regexp.MustCompile(`^gohost-linux-[0-9]+(\.[0-9]+)+\.img$`)

// Cache the signed manifest with its disk. Reverify both on offline runs.
func releaseDisk(ctx context.Context, upstream, tag, cache string, keyring *keys.Keyring) (string, error) {
	manifest, err := os.Open(filepath.Join(cache, "manifest.json"))
	if err == nil {
		defer manifest.Close()
		return verifyDisk(manifest, tag, cache, keyring, nil)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(cache), 0700); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(filepath.Dir(cache), ".download-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	get := func(name string) (io.ReadCloser, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream+"/"+tag+"/"+name, nil)
		if err != nil {
			return nil, err
		}
		client := http.Client{Timeout: 5 * time.Minute}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("download %s/%s: %s", tag, name, resp.Status)
		}
		return resp.Body, nil
	}
	body, err := get("manifest.json")
	if err != nil {
		return "", err
	}
	defer body.Close()
	path, err := verifyDisk(body, tag, stage, keyring, get)
	if err != nil {
		return "", err
	}
	if err := os.Rename(stage, cache); err != nil {
		return "", err
	}
	return filepath.Join(cache, filepath.Base(path)), nil
}

func verifyDisk(reader io.Reader, tag, dir string, keyring *keys.Keyring, get func(string) (io.ReadCloser, error)) (string, error) {
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit {
		return "", errors.New("oversized release manifest")
	}
	m, err := release.OpenManifest(data, keyring)
	if err != nil {
		return "", err
	}
	if m.Version.IsZero() || m.Version.Tag() != tag {
		return "", fmt.Errorf("manifest is for %s, want %s", m.Name(), tag)
	}
	var name string
	for _, f := range m.Files {
		if keylessImage.MatchString(f.Name) {
			if name != "" || f.Size > 256<<20 {
				return "", errors.New("expected one keyless image up to 256 MiB")
			}
			name = f.Name
		}
	}
	if name == "" {
		return "", fmt.Errorf("%s has no keyless disk", tag)
	}
	path := filepath.Join(dir, name)
	if get == nil {
		disk, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer disk.Close()
		return path, m.Check(name, disk)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600); err != nil {
		return "", err
	}
	body, err := get(name)
	if err != nil {
		return "", err
	}
	defer body.Close()
	disk, err := os.Create(path)
	if err != nil {
		return "", err
	}
	err = m.Check(name, io.TeeReader(body, disk))
	return path, errors.Join(err, disk.Close())
}
