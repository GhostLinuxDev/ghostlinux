package app

import (
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

type releaseManifest struct {
	Schema int    `json:"schema"`
	App    string `json:"app"`
	Kind   string `json:"kind,omitempty"`
	// Helpers are the helpers an app's release may run on a node.
	Helpers []string `json:"helpers,omitempty"`
	// MaxRequestBytes and RequestTimeout are the limits on a request the
	// app asks a node's proxy for, in place of its own.
	MaxRequestBytes int64  `json:"max_request_bytes,omitempty"`
	RequestTimeout  string `json:"request_timeout,omitempty"`
	// MaxReleaseMB is the largest executable the release asks a node to
	// take, in MiB, in place of its own limit.
	MaxReleaseMB int64     `json:"max_release_mb,omitempty"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	GoVersion    string    `json:"go_version,omitempty"`
	VCSRevision  string    `json:"vcs_revision"`
	VCSDirty     bool      `json:"vcs_dirty"`
	BuiltAt      time.Time `json:"built_at"`
}

// releaseID is the release's ID: the SHA-256 of what its manifest asks of a
// node, which changes with its executable, helpers or limits.
func (m releaseManifest) releaseID() string {
	return apprelease.ID(apprelease.Manifest{
		Schema: m.Schema, App: m.App, Kind: m.Kind, Helpers: m.Helpers,
		MaxRequestBytes: m.MaxRequestBytes, RequestTimeout: m.RequestTimeout, MaxReleaseMB: m.MaxReleaseMB,
		SHA256: m.SHA256, Size: m.Size,
	})
}

// idOn is the release's ID on the node whose status is given: its
// releaseID, or the SHA-256 of its executable on a node from before nodes
// took those.
func (m releaseManifest) idOn(status nodeclient.Status) string {
	if status.ReleaseIDs == apprelease.IDs {
		return m.releaseID()
	}
	return m.SHA256
}

func buildApp(dir string, app config.App, noSign, verbose bool) (releaseManifest, error) {
	var manifest releaseManifest
	var key ed25519.PrivateKey
	if !noSign {
		var err error
		key, err = signing.Load(app.Secrets)
		if err != nil {
			return manifest, exit.Failed(err)
		}
	}

	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		return manifest, err
	}
	lock, err := os.OpenFile(filepath.Join(bin, ".build.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return manifest, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return manifest, err
	}
	work, err := os.MkdirTemp(bin, ".build-")
	if err != nil {
		return manifest, err
	}
	defer os.RemoveAll(work)

	binary := filepath.Join(work, "app")
	manifest, err = makeRelease(dir, app, binary, verbose)
	if err != nil {
		return manifest, err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return manifest, err
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(work, "manifest.json"), data, 0644); err != nil {
		return manifest, err
	}
	if key != nil {
		signature := ed25519.Sign(key, data)
		if err := os.WriteFile(filepath.Join(work, "manifest.sig"), signature, 0644); err != nil {
			return manifest, err
		}
	}
	// Remove any stale signature before replacing its corresponding manifest.
	if err := os.Remove(filepath.Join(bin, "manifest.sig")); err != nil && !os.IsNotExist(err) {
		return manifest, err
	}
	for _, name := range []string{"app", "manifest.json"} {
		if err := os.Rename(filepath.Join(work, name), filepath.Join(bin, name)); err != nil {
			return manifest, err
		}
	}
	if key != nil {
		if err := os.Rename(filepath.Join(work, "manifest.sig"), filepath.Join(bin, "manifest.sig")); err != nil {
			return manifest, err
		}
	}
	return manifest, nil
}

// makeRelease runs make ghost-build in the app folder, which writes the
// app's executable to bin/app in whatever language it is written, then moves
// that to binary and describes it. ghost removes bin/app first, so that a
// build that writes nothing cannot pass off an old executable as new.
func makeRelease(dir string, app config.App, binary string, verbose bool) (releaseManifest, error) {
	built := filepath.Join(dir, binaryName)
	err := os.Remove(built)
	if err != nil && !os.IsNotExist(err) {
		return releaseManifest{}, err
	}
	cmd := exec.Command("make", buildTarget)
	cmd.Dir = dir
	// Standard output is kept for ghost's own, such as with --json.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if verbose {
		fmt.Fprintln(os.Stderr, cmd)
	}
	err = cmd.Run()
	if err != nil {
		return releaseManifest{}, fmt.Errorf("make %s in %s, which must write %s: %w", buildTarget, dir, binaryName, err)
	}
	err = os.Rename(built, binary)
	if os.IsNotExist(err) {
		return releaseManifest{}, fmt.Errorf("make %s wrote no %s", buildTarget, binaryName)
	}
	if err != nil {
		return releaseManifest{}, err
	}
	err = checkExecutable(binary)
	if err != nil {
		return releaseManifest{}, err
	}
	manifest, err := describeRelease(binary, app.Name)
	if err != nil {
		return manifest, err
	}
	limit := config.ReleaseLimit(app)
	if manifest.Size > limit {
		return manifest, fmt.Errorf("%s is %.1f MiB, more than the %d MiB a node takes; set max_release_mb in %s to raise the limit, up to %d", binaryName, float64(manifest.Size)/(1<<20), limit>>20, config.FileName, config.MaxReleaseMB)
	}
	manifest.Kind = app.Kind
	manifest.Helpers = app.Helpers
	manifest.MaxRequestBytes, manifest.RequestTimeout = app.MaxRequestBytes, app.RequestTimeout
	manifest.MaxReleaseMB = app.MaxReleaseMB
	manifest.VCSRevision, err = gitRevision(dir)
	if err != nil {
		return manifest, err
	}
	if manifest.VCSRevision != "" {
		manifest.VCSDirty, err = appChanged(dir)
		if err != nil {
			return manifest, err
		}
	}
	return manifest, nil
}

// checkExecutable refuses a file a node cannot run. A node has no C library
// and no dynamic loader, so an app must be a static executable for Linux on
// x86-64.
func checkExecutable(path string) error {
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("%s is not a Linux executable: %w", binaryName, err)
	}
	defer file.Close()
	if file.Class != elf.ELFCLASS64 || file.Machine != elf.EM_X86_64 {
		return fmt.Errorf("%s is for %s, not x86-64", binaryName, file.Machine)
	}
	if file.OSABI != elf.ELFOSABI_NONE && file.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("%s is for %s, not Linux", binaryName, file.OSABI)
	}
	// A static position-independent executable is ET_DYN without a loader.
	if file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN {
		return fmt.Errorf("%s is %s, not an executable", binaryName, file.Type)
	}
	for _, prog := range file.Progs {
		if prog.Type == elf.PT_INTERP {
			return fmt.Errorf("%s is linked dynamically, and a node has no C library: build it static, such as with CGO_ENABLED=0 for Go or the x86_64-unknown-linux-musl target for Rust", binaryName)
		}
	}
	return nil
}

// gitRevision returns the commit checked out in the app's repository, or
// nothing when the app is not in one or it has no commits.
func gitRevision(dir string) (string, error) {
	cmd := exec.Command("git", "--no-optional-locks", "rev-parse", "--verify", "--quiet", "HEAD")
	cmd.Dir = dir
	output, err := cmd.Output()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the app's Git revision: %w", err)
	}
	return strings.TrimSpace(string(output)), nil
}

// appChanged reports whether Git has uncommitted or untracked files in the app
// folder. Ignored files and ghost's own output in bin/ do not count.
func appChanged(dir string) (bool, error) {
	cmd := exec.Command("git", "--no-optional-locks", "status", "--porcelain", "--untracked-files=normal", "--", ".", ":(exclude)bin")
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("check the app folder for uncommitted changes: %w", err)
	}
	return len(output) != 0, nil
}

// describeRelease hashes the executable at path, and names the Go version
// that built it when it is a Go program.
func describeRelease(path, name string) (releaseManifest, error) {
	manifest := releaseManifest{Schema: 1, App: name, BuiltAt: time.Now().UTC()}
	file, err := os.Open(path)
	if err != nil {
		return manifest, err
	}
	defer file.Close()
	hash := sha256.New()
	manifest.Size, err = io.Copy(hash, file)
	if err != nil {
		return manifest, err
	}
	manifest.SHA256 = hex.EncodeToString(hash.Sum(nil))
	// An app in another language has no Go build information.
	info, err := buildinfo.ReadFile(path)
	if err == nil {
		manifest.GoVersion = info.GoVersion
	}
	return manifest, nil
}
