package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// buildRelease stands for make release-hashes in the checkout at root: it
// writes the files in builtFiles as the release's build, and counts its runs.
func buildRelease(root string, runs *int) func() error {
	return func() error {
		*runs++
		return githubtest.WriteBuild(filepath.Join(root, "output"), builtFiles)
	}
}

// releaseCheckout makes a Git checkout at tag r2026.12.2, with v0.1.0 before
// it, and the operator's secrets beside it.
func releaseCheckout(t *testing.T) (root, secrets string) {
	t.Helper()
	dir := t.TempDir()
	root, secrets = filepath.Join(dir, "ghostlinux"), filepath.Join(dir, "secrets")
	err := os.MkdirAll(filepath.Join(secrets, "deploy"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(secrets, "deploy", "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	giveKeyList(t, secrets)
	err = os.MkdirAll(root, 0755)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(name, "Test")
	}
	for _, name := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(name, "test@example.com")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
		}
	}
	writeText(t, filepath.Join(root, "go.mod"), "module "+repo.Ghost+"\n")
	writeText(t, filepath.Join(root, ".gitignore"), "output/\n")
	git("init", "--quiet")
	git("add", ".")
	git("commit", "--quiet", "-m", "first")
	git("tag", "v0.1.0")
	writeText(t, filepath.Join(root, "README.md"), "GoHost\n")
	git("add", ".")
	git("commit", "--quiet", "-m", "second")
	git("tag", "r2026.12.2")
	return root, secrets
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	err := os.WriteFile(path, []byte(text), 0644)
	if err != nil {
		t.Fatal(err)
	}
}

var builtFiles = map[string][]byte{
	"bzImage":                []byte("kernel"),
	"initramfs-node.cpio.gz": []byte("initramfs"),
	"gohost-linux-7.3.8.img": []byte("image"),
	"ghost-linux-amd64":      []byte("ghost"),
}

// TestRelease verifies a build against CI's, publishes it to the testing
// channel and promotes it to stable, as a maintainer does.
func TestRelease(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, err := release.ParseVersion("2026.12.2")
	if err != nil {
		t.Fatal(err)
	}
	builds := 0
	built := buildRelease(root, &builds)
	hub := githubtest.New()
	keyring, err := keylist.Keyring(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	manifestPath := filepath.Join(root, releaseOutput, systemrelease.ManifestFile)

	// A build that differs from CI's is not signed.
	different := maps.Clone(builtFiles)
	different["initramfs-node.cpio.gz"] = []byte("another initramfs")
	hub.Builds["r2026.12.2"] = different
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "initramfs-node.cpio.gz") || config.Exists(manifestPath) {
		t.Fatalf("verified a build that differs from CI's: %v", err)
	}
	// Nor is a release with no tag, which is not built.
	builds = 0
	other, _ := release.ParseVersion("2026.12.3")
	err = verifyRelease(root, secrets, other, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no tag") || builds != 0 {
		t.Fatalf("verified a release with no tag: %v, %d builds", err, builds)
	}
	// A release CI has not built is not built here either.
	delete(hub.Builds, "r2026.12.2")
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no CI build") || builds != 0 {
		t.Fatalf("verified a release CI has not built: %v, %d builds", err, builds)
	}
	// A build here that fails stops verify.
	hub.Builds["r2026.12.2"] = builtFiles
	failed := func() error { return fmt.Errorf("make release-hashes: exit status 2") }
	err = verifyRelease(root, secrets, version, "", failed, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "exit status 2") || config.Exists(manifestPath) {
		t.Fatalf("verified after a failed build: %v", err)
	}

	// The same build is signed, with the node's files only and the newest v
	// tag as the oldest ghost.
	hub.Builds["r2026.12.2"] = builtFiles
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err != nil || builds != 1 {
		t.Fatalf("verify: %v, %d builds", err, builds)
	}
	// Only a verify that succeeded says so, last, after a blank line.
	verified := "\n\nRelease verified, publish with: ghost release publish 2026.12.2\n"
	if !strings.HasSuffix(out.String(), verified) || strings.Count(out.String(), "Release verified") != 1 {
		t.Fatalf("verify did not end by saying the release was verified:\n%s", out.String())
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != version || manifest.Ghost != "v0.1.0" || len(manifest.Files) != 3 {
		t.Fatalf("manifest: %+v", manifest)
	}
	if _, ok := manifest.File("ghost-linux-amd64"); ok {
		t.Fatal("the manifest names ghost")
	}

	// Publishing attaches the files and the manifest, then moves testing.
	err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	published := hub.Releases["r2026.12.2"]
	if len(published) != 4 || published[systemrelease.ManifestFile] == nil || published["bzImage"] == nil {
		t.Fatalf("published %v", slicesOf(published))
	}
	testing1 := channelAt(t, hub, keyring, release.Testing)
	if testing1.Revision != 1 || testing1.Version != version || testing1.Manifest != release.HashFile(data) {
		t.Fatalf("testing channel: %+v", testing1)
	}
	if _, ok := hub.Releases[github.ChannelsRelease]["stable.json"]; ok {
		t.Fatal("publishing moved stable")
	}

	// Promoting names the published release in stable, and again in
	// testing with the next revision.
	err = promoteRelease(secrets, release.Stable, version, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	stable := channelAt(t, hub, keyring, release.Stable)
	if stable.Revision != 1 || stable.Version != version {
		t.Fatalf("stable channel: %+v", stable)
	}
	err = promoteRelease(secrets, release.Testing, version, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	if channelAt(t, hub, keyring, release.Testing).Revision != 2 {
		t.Fatal("testing did not move to revision 2")
	}

	// A release that was never published cannot be promoted.
	err = promoteRelease(secrets, release.Stable, other, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("promoted a release that was not published: %v", err)
	}

	// A channel file signed by a key the list does not hold is not taken
	// as the last revision.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := release.SignChannel(release.Channel{Channel: release.Stable, Revision: 99, Version: version, Manifest: release.HashFile(data)}, keys.Ed25519Signer(stranger))
	if err != nil {
		t.Fatal(err)
	}
	hub.Releases[github.ChannelsRelease]["stable.json"] = forged
	err = promoteRelease(secrets, release.Stable, version, hub, &out)
	if err == nil {
		t.Fatal("moved a channel whose published file another key signed")
	}

	// A file changed after the manifest was signed is not published.
	writeText(t, filepath.Join(root, releaseOutput, "bzImage"), "another kernel")
	hub.Releases = map[string]map[string][]byte{}
	err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	if err == nil || len(hub.Releases) != 0 {
		t.Fatalf("published a file that does not match the manifest: %v", err)
	}
}

// TestVerifyReleaseAtTag builds a checkout that is not at the release's tag
// at the tag, and returns it afterwards to the branch it was on, or to the
// commit it was at, whether or not the build succeeded.
func TestVerifyReleaseAtTag(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, _ := release.ParseVersion("2026.12.2")
	git := func(args ...string) string {
		t.Helper()
		output, err := repo.Git(root, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(output)
	}
	tagged := git("rev-parse", "r2026.12.2^{commit}")
	writeText(t, filepath.Join(root, "README.md"), "GoHost, later\n")
	git("commit", "--quiet", "-a", "-m", "third")
	branch := git("symbolic-ref", "--short", "HEAD")
	later := git("rev-parse", "HEAD")

	builds := 0
	at := ""
	built := buildRelease(root, &builds)
	build := func() error {
		at = git("rev-parse", "HEAD")
		return built()
	}
	hub := githubtest.New()
	hub.Builds["r2026.12.2"] = builtFiles
	err := verifyRelease(root, secrets, version, "", build, hub, &strings.Builder{})
	if err != nil || builds != 1 || at != tagged {
		t.Fatalf("verified %v with %d builds at %s, not once at the tag %s", err, builds, at, tagged)
	}
	if git("symbolic-ref", "--short", "HEAD") != branch || git("rev-parse", "HEAD") != later {
		t.Fatalf("the checkout was not returned to %s", branch)
	}

	// From a detached commit, and with a build that fails.
	git("checkout", "--quiet", "--detach", "v0.1.0")
	first := git("rev-parse", "HEAD")
	failed := func() error {
		at = git("rev-parse", "HEAD")
		return errors.New("make failed")
	}
	err = verifyRelease(root, secrets, version, "", failed, hub, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "make failed") || at != tagged {
		t.Fatalf("a failed build at %s gave %v", at, err)
	}
	if git("rev-parse", "HEAD") != first {
		t.Fatalf("the checkout was not returned to %s", first)
	}

	// A change to a tracked file is refused before anything is checked out.
	writeText(t, filepath.Join(root, ".gitignore"), "output/\nchanged/\n")
	builds = 0
	err = verifyRelease(root, secrets, version, "", built, hub, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "uncommitted") || builds != 0 || git("rev-parse", "HEAD") != first {
		t.Fatalf("verified a changed checkout: %v, %d builds", err, builds)
	}
}

func channelAt(t *testing.T, hub *githubtest.GitHub, keyring *keys.Keyring, channel string) *release.Channel {
	t.Helper()
	data, ok := hub.Releases[github.ChannelsRelease][channel+".json"]
	if !ok {
		t.Fatalf("no %s.json was published", channel)
	}
	opened, err := release.OpenChannel(data, keyring)
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

func slicesOf(files map[string][]byte) []string {
	var names []string
	for name := range files {
		names = append(names, name)
	}
	return names
}

// TestFetchRelease gives ghost upgrade --release a published release's files
// only when they match a manifest that a key in the list signed.
func TestFetchRelease(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, _ := release.ParseVersion("2026.12.2")
	builds := 0
	built := buildRelease(root, &builds)
	hub := githubtest.New()
	hub.Builds["r2026.12.2"] = builtFiles
	var out strings.Builder
	err := verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil {
		err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	pair, err := systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if pair.Name != "release 2026.12.2" || string(pair.Kernel.Data) != "kernel" || string(pair.Initramfs.Data) != "initramfs" ||
		pair.Kernel.Hash != release.HashFile([]byte("kernel")) {
		t.Fatalf("fetched %+v", pair)
	}
	data, err := os.ReadFile(pair.Kernel.Path)
	if err != nil || string(data) != "kernel" {
		t.Fatalf("the kernel's file: %q, %v", data, err)
	}

	// A file replaced on the release is refused.
	hub.Releases["r2026.12.2"]["bzImage"] = []byte("another kernel")
	_, err = systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err == nil {
		t.Fatal("took a kernel that does not match the manifest")
	}
	// So is a manifest a key outside the list signed.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := release.SignManifest(release.Manifest{Version: version, Ghost: "v0.1.0", Files: []release.File{
		{Name: "bzImage", SHA256: release.HashFile([]byte("another kernel")), Size: 14},
	}}, keys.Ed25519Signer(stranger))
	if err != nil {
		t.Fatal(err)
	}
	hub.Releases["r2026.12.2"][systemrelease.ManifestFile] = forged
	_, err = systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err == nil {
		t.Fatal("took a release whose manifest another key signed")
	}
	// And a release that was never published.
	other, _ := release.ParseVersion("2026.12.3")
	_, err = systemrelease.Fetch(secrets, other, hub, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("fetched an unpublished release: %v", err)
	}
}

// TestNoPrivateFiles checks that a release refuses the private image and its
// boot file, which carry the key list, and keeps the image with no keys.
func TestNoPrivateFiles(t *testing.T) {
	for _, name := range []string{"gohost-linux-7.3.8-keys.img", "initramfs-keys.cpio.gz"} {
		if isNodeFile(name) {
			t.Errorf("isNodeFile(%q) = true, want false", name)
		}
		err := checkNoPrivateFiles([]release.File{{Name: "bzImage"}, {Name: name}})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("checkNoPrivateFiles with %s: %v, want an error naming it", name, err)
		}
	}
	for _, name := range []string{"bzImage", "initramfs-node.cpio.gz", "gohost-linux-7.3.8.img"} {
		if !isNodeFile(name) {
			t.Errorf("isNodeFile(%q) = false, want true", name)
		}
	}
	err := checkNoPrivateFiles([]release.File{{Name: "bzImage"}, {Name: "initramfs-node.cpio.gz"}, {Name: "gohost-linux-7.3.8.img"}})
	if err != nil {
		t.Errorf("checkNoPrivateFiles with the release files: %v", err)
	}
}
