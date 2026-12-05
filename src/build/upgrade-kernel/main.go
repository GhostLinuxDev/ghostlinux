package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// pinsFile holds the LINUX_VERSION and LINUX_SHA256 defaults, in the
// repository's root, which is where this runs.
const pinsFile = "Makefile"

var (
	versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`)
	hashPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionPin     = regexp.MustCompile(`(?m)^LINUX_VERSION \?= ([^\r\n]+)$`)
	checksumPin    = regexp.MustCompile(`(?m)^LINUX_SHA256 \?= ([^\r\n]+)$`)
)

func main() {
	dryRun := flag.Bool("dry-run", false, "show the pinned and latest stable versions without downloading, building or pinning")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := upgrade(ctx, *dryRun); err != nil {
		fmt.Fprintln(os.Stderr, "Kernel upgrade failed:", err)
		os.Exit(1)
	}
}

// upgrade pins the latest stable kernel once it passes the checks. With
// dryRun it only says what it would do.
func upgrade(ctx context.Context, dryRun bool) error {
	source, err := os.ReadFile(pinsFile)
	if err != nil {
		return err
	}
	versions := versionPin.FindAllSubmatch(source, -1)
	hashes := checksumPin.FindAllSubmatch(source, -1)
	if len(versions) != 1 || len(hashes) != 1 || !versionPattern.Match(versions[0][1]) || !hashPattern.Match(hashes[0][1]) {
		return errors.New("expected one valid LINUX_VERSION and LINUX_SHA256 default in " + pinsFile)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	var release struct {
		Stable struct{ Version string } `json:"latest_stable"`
	}
	if err := fetch(ctx, client, "https://www.kernel.org/releases.json", func(r io.Reader) error {
		return json.NewDecoder(r).Decode(&release)
	}); err != nil {
		return err
	}
	version := release.Stable.Version
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("unexpected stable release version %q", version)
	}
	major, _, _ := strings.Cut(version, ".")
	baseURL := "https://cdn.kernel.org/pub/linux/kernel/v" + major + ".x/"
	name := "linux-" + version + ".tar.xz"
	var checksum string
	if err := fetch(ctx, client, baseURL+"sha256sums.asc", func(r io.Reader) error {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) == 2 && fields[1] == name && hashPattern.MatchString(fields[0]) {
				checksum = fields[0]
				return nil
			}
		}
		if err := scanner.Err(); err != nil {
			return err
		}
		return fmt.Errorf("kernel.org lists no SHA-256 for %s", name)
	}); err != nil {
		return err
	}
	if dryRun {
		pinned := string(versions[0][1])
		fmt.Printf("Pinned:        Linux %s\n", pinned)
		fmt.Printf("Latest stable: Linux %s (%s %s)\n", version, name, checksum)
		if pinned == version && string(hashes[0][1]) == checksum {
			fmt.Println("Nothing to upgrade.")
		} else {
			fmt.Printf("make upgrade-kernel would build Linux %s, run make check and make check-dhcp, and pin it.\n", version)
		}
		return nil
	}
	if err := os.MkdirAll("output", 0755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("output", "kernel-upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err := verifyArchive(ctx, baseURL, name, checksum, work); err != nil {
		return err
	}
	oldVersion := string(versions[0][1])
	if oldVersion == version && string(hashes[0][1]) == checksum {
		fmt.Printf("Linux %s is already pinned. Cached archive verified.\n", version)
		return nil
	}
	pinned := versionPin.ReplaceAll(source, []byte("LINUX_VERSION ?= "+version))
	pinned = checksumPin.ReplaceAll(pinned, []byte("LINUX_SHA256 ?= "+checksum))
	if err := testAndPin(ctx, work, version, checksum, source, pinned); err != nil {
		return err
	}
	fmt.Printf("Linux %s passed the static and DHCP checks and is now pinned.\n", version)
	if oldVersion != version {
		old := filepath.Join("output", "linux-"+oldVersion+".tar.xz")
		if err := os.Remove(old); err == nil {
			fmt.Printf("Removed %s.\n", old)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, url string, read func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: %s", url, res.Status)
	}
	return read(res.Body)
}

func verifyArchive(ctx context.Context, baseURL, name, checksum, work string) error {
	archive := filepath.Join("output", name)
	candidate := archive
	if _, err := os.Stat(archive); errors.Is(err, os.ErrNotExist) {
		fmt.Println("Downloading", name)
		candidate = filepath.Join(work, name)
		if err := fetch(ctx, &http.Client{Timeout: 10 * time.Minute}, baseURL+name, func(r io.Reader) error {
			return writeFrom(candidate, r)
		}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	hash := sha256.New()
	file, err := os.Open(candidate)
	if err != nil {
		return err
	}
	_, err = io.Copy(hash, file)
	_ = file.Close()
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != checksum {
		return fmt.Errorf("SHA-256 mismatch for %s", name)
	}
	if candidate != archive {
		return os.Rename(candidate, archive)
	}
	return nil
}

func writeFrom(path string, source io.Reader) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, source)
	return errors.Join(err, file.Close())
}

func testAndPin(ctx context.Context, work, version, checksum string, source, pinned []byte) (err error) {
	bootFiles := []string{"bzImage", "initramfs.cpio.gz", "gen_init_cpio", "kernel.key"}
	for _, name := range bootFiles {
		file, err := os.Open(filepath.Join("output", name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		err = writeFrom(filepath.Join(work, name), file)
		_ = file.Close()
		if err != nil {
			return err
		}
	}
	info, err := os.Stat(pinsFile)
	if err != nil {
		return err
	}
	staged := filepath.Join(work, pinsFile)
	if err := os.WriteFile(staged, pinned, info.Mode().Perm()); err != nil {
		return err
	}

	defer func() {
		if err == nil {
			return
		}
		for _, name := range bootFiles {
			path := filepath.Join("output", name)
			restoreErr := os.Rename(filepath.Join(work, name), path)
			if errors.Is(restoreErr, os.ErrNotExist) {
				restoreErr = os.Remove(path)
				if errors.Is(restoreErr, os.ErrNotExist) {
					restoreErr = nil
				}
			}
			if restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restore %s: %w", path, restoreErr))
			}
		}
	}()
	fmt.Printf("Building and testing Linux %s…\n", version)
	// The boot checks run the initramfs that carries the demo app, with no
	// disk.
	if err := runMake(ctx, "build", "LINUX_VERSION="+version, "LINUX_SHA256="+checksum); err != nil {
		return err
	}
	if err := runMake(ctx, "check", "check-dhcp"); err != nil {
		return err
	}
	current, err := os.ReadFile(pinsFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(source, current) {
		return errors.New(pinsFile + " changed during the upgrade. The pins were kept")
	}
	return os.Rename(staged, pinsFile)
}

func runMake(ctx context.Context, args ...string) error {
	make := os.Getenv("UPGRADE_MAKE")
	if make == "" {
		make = "make"
	}
	cmd := exec.CommandContext(ctx, make, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	for _, variable := range os.Environ() {
		key, _, _ := strings.Cut(variable, "=")
		switch key {
		case "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES":
			continue
		}
		cmd.Env = append(cmd.Env, variable)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("make %s: %w", args[0], err)
	}
	return nil
}
