package app

import (
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type releaseManifest struct {
	Schema      int       `json:"schema"`
	App         string    `json:"app"`
	Kind        string    `json:"kind,omitempty"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	GoVersion   string    `json:"go_version"`
	VCSRevision string    `json:"vcs_revision"`
	VCSDirty    bool      `json:"vcs_dirty"`
	BuiltAt     time.Time `json:"built_at"`
}

func buildApp(dir string, config appConfig, noSign, verbose bool) (releaseManifest, error) {
	var manifest releaseManifest
	var key ed25519.PrivateKey
	if !noSign {
		secrets, err := secretsDir(dir, config)
		if err != nil {
			return manifest, commandError{3, err}
		}
		key, err = loadDeployKey(secrets)
		if err != nil {
			return manifest, commandError{3, err}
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
	if config.Kind == kindService {
		manifest, err = prebuiltRelease(dir, config, binary)
	} else {
		manifest, err = compileRelease(dir, config, work, binary, verbose)
	}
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

// prebuiltRelease copies a background service's executable, built by other
// means, to binary and describes it. Its Git state is another project's, so
// it is never counted as uncommitted.
func prebuiltRelease(dir string, config appConfig, binary string) (releaseManifest, error) {
	source := filepath.Join(dir, config.Binary)
	data, err := os.ReadFile(source)
	if err != nil {
		return releaseManifest{}, fmt.Errorf("read %s, which the service's build makes: %w", config.Binary, err)
	}
	err = os.WriteFile(binary, data, 0755)
	if err != nil {
		return releaseManifest{}, err
	}
	manifest, err := describeRelease(binary, config.Name)
	// A service need not be written in Go.
	if err != nil && manifest.Size == 0 {
		return manifest, err
	}
	manifest.Kind = kindService
	manifest.VCSDirty = false
	return manifest, nil
}

// compileRelease builds the app's Go package to binary and describes it.
func compileRelease(dir string, config appConfig, work, binary string, verbose bool) (releaseManifest, error) {
	args := []string{"build", "-trimpath", "-mod=readonly", "-buildvcs=true", "-ldflags", config.Build.LDFlags, "-o", binary}
	if len(config.Build.Tags) != 0 {
		args = append(args, "-tags", strings.Join(config.Build.Tags, ","))
	}
	args = append(args, config.Build.Package)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOTMPDIR="+work)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if verbose {
		fmt.Fprintln(os.Stderr, cmd)
	}
	err := cmd.Run()
	if err != nil {
		return releaseManifest{}, fmt.Errorf("build Linux app: %w", err)
	}
	manifest, err := describeRelease(binary, config.Name)
	if err != nil {
		return manifest, err
	}
	// Go marks the build as modified for a change anywhere in the repository.
	// Only the app folder counts.
	if manifest.VCSDirty {
		if manifest.VCSDirty, err = appChanged(dir); err != nil {
			return manifest, err
		}
	}
	return manifest, nil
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
	// The hash and size are filled in even when this fails.
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return manifest, err
	}
	manifest.GoVersion = info.GoVersion
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			manifest.VCSRevision = setting.Value
		case "vcs.modified":
			manifest.VCSDirty = setting.Value == "true"
		}
	}
	return manifest, nil
}
