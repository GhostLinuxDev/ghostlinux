package app

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	// releaseOutput is where make release-hashes puts a release's files, in
	// the checkout.
	releaseOutput = "output/release"
	// releaseHashesLog is the SHA-256 of each file make release-hashes
	// built, one "hash  name" a line, as CI's artifact holds it too.
	releaseHashesLog = "output/log/release-hashes.log"
	// manifestFile is a release's signed manifest, beside its files.
	manifestFile = "manifest.json"
	// channelsRelease is the fixed release that holds the channel files.
	channelsRelease = "channels"
	// releaseKernel and releaseInitramfs are a release's kernel and
	// initramfs, which a node boots, by their names in the release.
	releaseKernel    = "bzImage"
	releaseInitramfs = "initramfs-node.cpio.gz"
)

// releaseHost is where the project's releases are built and published:
// GitHub, through gh.
type releaseHost interface {
	// ciRelease puts in dir what the release-hashes workflow built for tag
	// at commit: release/, its files, and log/release-hashes.log.
	ciRelease(tag, commit, dir string) error
	// download fetches the file name of release tag into dir, and reports
	// false when the release or the file is not there.
	download(tag, name, dir string) (bool, error)
	// publish attaches files to release tag, making the release if there
	// is none. With replace, a file of the same name is replaced.
	publish(tag string, files []string, replace bool) error
}

// isNodeFile reports whether name, a file make release-hashes built, is one a
// node runs, and so goes in the manifest. ghost's own binaries are released
// with its v tags.
func isNodeFile(name string) bool {
	return name == releaseKernel || name == releaseInitramfs || (strings.HasPrefix(name, "gohost-linux-") && strings.HasSuffix(name, ".img") && !isPrivateFile(name))
}

// isPrivateFile reports whether name is one of the files that carry the
// operator's key list, the private image and its boot file, which make image
// builds only with a key list and which a release never holds.
func isPrivateFile(name string) bool {
	return name == "initramfs-keys.cpio.gz" || (strings.HasPrefix(name, "gohost-linux-") && strings.HasSuffix(name, "-keys.img"))
}

// checkNoPrivateFiles refuses a release that holds a file carrying the
// operator's key list.
func checkNoPrivateFiles(files []release.File) error {
	for _, file := range files {
		if isPrivateFile(file.Name) {
			return fmt.Errorf("the release holds %s, which carries the key list: a release holds only the image with no keys", file.Name)
		}
	}
	return nil
}

// verifyRelease builds the release's files in the checkout at root with
// build, checks that they are those CI built for the release's tag, and signs
// their manifest with the deploy key. The checkout must have no change to a
// tracked file. One not at the tag is checked out at it for the build, in
// place, so that the build's caches are kept, and returned afterwards to the
// branch or commit it was at. CI's build is fetched first, so a release CI
// has not built stops verify before the longer build here.
func verifyRelease(root, secrets string, version release.Version, oldestGhost string, build func() error, host releaseHost, out io.Writer) error {
	tag := version.Tag()
	commit, err := gitOutput(root, "rev-parse", "--verify", "--quiet", tag+"^{commit}")
	if err != nil {
		return fmt.Errorf("there is no tag %s", tag)
	}
	commit = strings.TrimSpace(commit)
	head, err := gitOutput(root, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	head = strings.TrimSpace(head)
	changed, err := gitOutput(root, "status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return err
	}
	if strings.TrimSpace(changed) != "" {
		return errors.New("the checkout has uncommitted changes")
	}
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	if oldestGhost == "" {
		described, err := gitOutput(root, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", tag)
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
	err = host.ciRelease(tag, commit, ci)
	if err != nil {
		return err
	}
	built, err := readReleaseHashes(filepath.Join(ci, "log", "release-hashes.log"), filepath.Join(ci, "release"))
	if err != nil {
		return fmt.Errorf("CI's build: %w", err)
	}
	err = buildAtTag(root, tag, commit, head, build, out)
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
	path := filepath.Join(root, releaseOutput, manifestFile)
	err = os.WriteFile(path, append(data, '\n'), 0644)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed the manifest of release %s, for ghost %s or later.\n", version, oldestGhost)
	fmt.Fprintf(out, "  Key:      %s\n", signer.Public().Fingerprint())
	fmt.Fprintf(out, "  Manifest: %s\n", filepath.Join(releaseOutput, manifestFile))
	fmt.Fprintf(out, "\nRelease verified, publish with: ghost release publish %s\n", version)
	return nil
}

// buildAtTag runs build in the checkout at root with commit, the tag's,
// checked out. A checkout at head, another commit, is checked out at the tag
// first and returned to its branch, or to head if it was on none, afterwards,
// whether or not the build succeeded.
func buildAtTag(root, tag, commit, head string, build func() error, out io.Writer) error {
	if head == commit {
		fmt.Fprintf(out, "Building %s here with make release-hashes, to compare with CI's build.\n", tag)
		return build()
	}
	back := head
	branch, err := gitOutput(root, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err == nil {
		back = strings.TrimSpace(branch)
	}
	_, err = gitOutput(root, "checkout", "--quiet", "--detach", commit)
	if err != nil {
		return fmt.Errorf("check out %s: %w", tag, err)
	}
	fmt.Fprintf(out, "Checked out %s. Building it here with make release-hashes, to compare with CI's build.\n", tag)
	built := build()
	_, err = gitOutput(root, "checkout", "--quiet", back)
	if err != nil {
		err = fmt.Errorf("the checkout is left at %s: return it to %s yourself: %w", tag, back, err)
		return errors.Join(built, err)
	}
	fmt.Fprintf(out, "Returned the checkout to %s.\n", back)
	return built
}

// publishRelease attaches the release's files and its signed manifest to its
// tag's release, and then points channel at it. The channel file goes last,
// so that it never names files that are not there yet.
func publishRelease(root, secrets string, version release.Version, channel string, host releaseHost, out io.Writer) error {
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, releaseOutput)
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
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
	files = append(files, filepath.Join(dir, manifestFile))
	err = host.publish(version.Tag(), files, false)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Published release %s: %d files and its manifest.\n", version, len(manifest.Files))
	return moveChannel(channel, version, release.HashFile(data), signer, keyring, host, out)
}

// promoteRelease points channel at a release already published, by its
// manifest there. An older release than the channel names pulls a bad one
// back.
func promoteRelease(secrets, channel string, version release.Version, host releaseHost, out io.Writer) error {
	signer, keyring, err := releaseSigner(secrets)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ghost-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	found, err := host.download(version.Tag(), manifestFile, dir)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("release %s has no manifest; publish it first", version)
	}
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return err
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		return err
	}
	if manifest.Version != version {
		return fmt.Errorf("the manifest of release %s is of %s", version, manifest.Version)
	}
	return moveChannel(channel, version, release.HashFile(data), signer, keyring, host, out)
}

// moveChannel signs the next revision of channel's file, naming version and
// its manifest, and puts it in place of the one published.
func moveChannel(channel string, version release.Version, manifest string, signer keys.Signer, keyring *keys.Keyring, host releaseHost, out io.Writer) error {
	dir, err := os.MkdirTemp("", "ghost-channel-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	name := channel + ".json"
	found, err := host.download(channelsRelease, name, dir)
	if err != nil {
		return err
	}
	last := release.Channel{Channel: channel}
	if found {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		current, err := release.OpenChannel(data, keyring)
		if err != nil {
			return fmt.Errorf("the published %s: %w", name, err)
		}
		if current.Channel != channel {
			return fmt.Errorf("the published %s is for the %s channel", name, current.Channel)
		}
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
	err = host.publish(channelsRelease, []string{path}, true)
	if err != nil {
		return err
	}
	if found && version.Compare(last.Version) < 0 {
		fmt.Fprintf(out, "Moved the %s channel back from %s to %s, as revision %d.\n", channel, last.Version, version, next.Revision)
	} else {
		fmt.Fprintf(out, "The %s channel names %s, as revision %d.\n", channel, version, next.Revision)
	}
	return nil
}

// releaseSigner returns the deploy key as the signer of releases, if the
// operator's key list lets it sign them, and a keyring that trusts what the
// list does, to open what is published.
func releaseSigner(secrets string) (keys.Signer, *keys.Keyring, error) {
	err := checkReleaseKey(secrets)
	if err != nil {
		return nil, nil, err
	}
	keyring, err := operatorKeyring(secrets)
	if err != nil {
		return nil, nil, err
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		return nil, nil, err
	}
	return keys.Ed25519Signer(deploy), keyring, nil
}

// operatorKeyring returns a keyring holding the operator's key list, as a
// node enrolled with it holds it.
func operatorKeyring(secrets string) (*keys.Keyring, error) {
	envelope, _, err := readKeyListFile(secrets)
	if err != nil {
		return nil, err
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		return nil, err
	}
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		return nil, err
	}
	_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
	if err != nil {
		return nil, err
	}
	return keyring, nil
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

// readReleaseHashes reads a release-hashes log and checks each file it names
// in dir against it, returning the files in the log's order.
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
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.New()
		size, err := io.Copy(sum, f)
		f.Close()
		if err != nil {
			return nil, err
		}
		if hex.EncodeToString(sum.Sum(nil)) != hash {
			return nil, fmt.Errorf("%s is not the file %s names; it changed since that build", path, log)
		}
		files = append(files, release.File{Name: name, SHA256: hash, Size: size})
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s names no files", log)
	}
	return files, nil
}

// sameHashes returns nil if both builds made the same files with the same
// hashes.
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

// releaseOptions are ghost release's options.
type releaseOptions struct {
	// ghost is the oldest ghost a release's manifest allows.
	ghost string
	// channel is the channel ghost release publish moves.
	channel string
}

// releaseCommand runs ghost release verify, publish or promote, in the
// ghostlinux checkout, with the operator's deploy key and key list.
func releaseCommand(subcommand string, args []string, options releaseOptions) error {
	usage := exit.Usage(errors.New("usage: ghost release verify <version>, ghost release publish <version> or ghost release promote <channel> <version>"))
	want := 1
	if subcommand == "promote" {
		want = 2
	}
	if len(args) != want {
		return usage
	}
	version, err := release.ParseVersion(strings.TrimPrefix(args[want-1], "r"))
	if err != nil {
		return exit.Usage(err)
	}
	channel := options.channel
	if subcommand == "promote" {
		channel = args[0]
	}
	if channel != release.Testing && channel != release.Stable {
		return exit.Usage(fmt.Errorf("the channels are %s and %s, not %q", release.Testing, release.Stable, channel))
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := builtFile(dir, "")
	if err != nil {
		return exit.Usage(err)
	}
	root = filepath.Clean(root)
	if moduleOf(root) != ghostModule {
		return exit.Usage(fmt.Errorf("run ghost release in the ghostlinux checkout, not in %s", root))
	}
	secrets, err := operator.Dir()
	if err != nil {
		return exit.Failed(err)
	}
	host := githubReleases{dir: root}
	switch subcommand {
	case "verify":
		err = verifyRelease(root, secrets, version, options.ghost, makeReleaseHashes(root), host, os.Stdout)
	case "publish":
		err = publishRelease(root, secrets, version, channel, host, os.Stdout)
	case "promote":
		err = promoteRelease(secrets, channel, version, host, os.Stdout)
	default:
		return usage
	}
	if err != nil {
		return exit.Failed(err)
	}
	return nil
}

// makeReleaseHashes returns a build that runs make release-hashes in the
// checkout at root, which builds a release's files into output/release and
// their hashes into output/log/release-hashes.log. Its output is shown as it
// runs.
func makeReleaseHashes(root string) func() error {
	return func() error {
		cmd := exec.Command("make", "release-hashes")
		cmd.Dir = root
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if err != nil {
			return fmt.Errorf("make release-hashes: %w", err)
		}
		return nil
	}
}

// fetchRelease downloads into dir the kernel and initramfs of release
// version, and its manifest, and returns them once they match the manifest,
// which a key in the operator's list that may sign releases must have signed.
func fetchRelease(secrets string, version release.Version, host releaseHost, dir string) (systemPair, error) {
	keyring, err := operatorKeyring(secrets)
	if err != nil {
		return systemPair{}, err
	}
	tag := version.Tag()
	found, err := host.download(tag, manifestFile, dir)
	if err != nil {
		return systemPair{}, err
	}
	if !found {
		return systemPair{}, fmt.Errorf("release %s has no manifest; is it published?", version)
	}
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return systemPair{}, err
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		return systemPair{}, err
	}
	if manifest.Version != version {
		return systemPair{}, fmt.Errorf("the manifest of release %s is of %s", version, manifest.Name())
	}
	own := ghostVersion()
	if own != "" {
		err = manifest.AllowsGhost(own)
		if err != nil {
			return systemPair{}, err
		}
	}
	pair := systemPair{name: manifest.Name(), manifest: data}
	for _, file := range []struct {
		name string
		into *upgradeFile
	}{{releaseKernel, &pair.kernel}, {releaseInitramfs, &pair.initramfs}} {
		found, err := host.download(tag, file.name, dir)
		if err != nil {
			return systemPair{}, err
		}
		if !found {
			return systemPair{}, fmt.Errorf("release %s has no %s", version, file.name)
		}
		path := filepath.Join(dir, file.name)
		body, err := os.ReadFile(path)
		if err != nil {
			return systemPair{}, err
		}
		err = manifest.Check(file.name, bytes.NewReader(body))
		if err != nil {
			return systemPair{}, err
		}
		*file.into = upgradeFile{path: path, data: body, hash: release.HashFile(body)}
	}
	return pair, nil
}

// ghostVersion returns this ghost's version when it is a release of ghost,
// vMAJOR.MINOR.PATCH, and "" for a build between releases.
func ghostVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || strings.ContainsAny(strings.TrimPrefix(info.Main.Version, "v"), "-+") {
		return ""
	}
	if strings.Count(info.Main.Version, ".") != 2 || !strings.HasPrefix(info.Main.Version, "v") {
		return ""
	}
	return info.Main.Version
}
