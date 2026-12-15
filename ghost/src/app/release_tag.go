package app

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
)

// releaseBranch is the branch whose commits are tagged as releases.
const releaseBranch = "main"

// ghostModule is the module of ghost's own repository, whose apps, the
// canary and the website, are deployed from main, so their releases are not
// tagged.
const ghostModule = "github.com/ghostlinuxdev/ghostlinux"

// tagRelease tags the commit a release was built from as <app>_r<n>, where n
// is one more than the app's highest tag. It returns the tag and whether it
// was made now. A commit that already has one of the app's tags keeps it, so
// deploying a release again, or to another host, makes no second tag. A
// release from ghost's own repository is not tagged, and gets no tag.
func tagRelease(dir string, manifest releaseManifest) (string, bool, error) {
	revision := manifest.VCSRevision
	if manifest.VCSDirty {
		return "", false, errors.New("the release was built with uncommitted changes")
	}
	// A copy of an app in an ignored folder, as the checks make, builds with
	// the revision of the repository around it, which does not hold its code.
	tracked, err := gitOutput(dir, "ls-files", "--", ".")
	if err != nil {
		return "", false, err
	}
	if strings.TrimSpace(tracked) == "" {
		return "", false, errors.New("the app's folder is not tracked by Git")
	}
	top, err := gitOutput(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", false, err
	}
	if moduleOf(strings.TrimSpace(top)) == ghostModule {
		return "", false, nil
	}
	_, err = gitOutput(dir, "merge-base", "--is-ancestor", revision, "refs/heads/"+releaseBranch)
	if err != nil {
		return "", false, fmt.Errorf("commit %.12s is not on %s", revision, releaseBranch)
	}
	prefix := manifest.App + "_r"
	existing, err := gitOutput(dir, "tag", "--points-at", revision)
	if err != nil {
		return "", false, err
	}
	for _, tag := range strings.Fields(existing) {
		if releaseNumber(tag, prefix) > 0 {
			return tag, false, nil
		}
	}
	all, err := gitOutput(dir, "tag", "--list")
	if err != nil {
		return "", false, err
	}
	last := 0
	for _, tag := range strings.Fields(all) {
		last = max(last, releaseNumber(tag, prefix))
	}
	tag := prefix + strconv.Itoa(last+1)
	message := fmt.Sprintf("%s release %s", manifest.App, manifest.releaseID())
	_, err = gitOutput(dir, "tag", "--annotate", "--message", message, tag, revision)
	if err != nil {
		return "", false, err
	}
	return tag, true, nil
}

// moduleOf returns the module that the go.mod in dir declares, or "" when
// there is none.
func moduleOf(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		module, ok := strings.CutPrefix(strings.TrimSpace(line), "module ")
		if ok {
			return strings.Trim(strings.TrimSpace(module), `"`)
		}
	}
	return ""
}

// onThisMachine reports whether every named host is on this machine, as a
// node in QEMU is. A deploy to those alone is a test, and is not tagged.
func onThisMachine(app config.App, names []string) bool {
	for _, name := range names {
		address := app.Hosts[name].Address
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		if host == "localhost" {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return true
}

// releaseNumber returns the number of a release tag with this prefix, or 0
// for any other tag.
func releaseNumber(tag, prefix string) int {
	digits, ok := strings.CutPrefix(tag, prefix)
	if !ok || digits == "" || strings.Trim(digits, "0123456789") != "" || digits[0] == '0' {
		return 0
	}
	number, err := strconv.Atoi(digits)
	if err != nil {
		return 0
	}
	return number
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}
