package appbuild

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
)

// releaseBranch is the branch whose commits are tagged as releases.
const releaseBranch = "main"

// Tag reuses the app's tag for this commit or creates the next <app>_r<n> and
// reports whether it was new. It skips ghost's own repository.
func Tag(dir string, manifest Manifest) (string, bool, error) {
	revision := manifest.VCSRevision
	if manifest.VCSDirty {
		return "", false, errors.New("the release was built with uncommitted changes")
	}
	// Ignored copies inherit the parent repository's revision.
	tracked, err := repo.Git(dir, "ls-files", "--", ".")
	if err != nil {
		return "", false, err
	}
	if strings.TrimSpace(tracked) == "" {
		return "", false, errors.New("the app's folder is not tracked by Git")
	}
	top, err := repo.Git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", false, err
	}
	if repo.Module(strings.TrimSpace(top)) == repo.Ghost {
		return "", false, nil
	}
	_, err = repo.Git(dir, "merge-base", "--is-ancestor", revision, "refs/heads/"+releaseBranch)
	if err != nil {
		return "", false, fmt.Errorf("commit %.12s is not on %s", revision, releaseBranch)
	}
	prefix := manifest.App + "_r"
	existing, err := repo.Git(dir, "tag", "--points-at", revision)
	if err != nil {
		return "", false, err
	}
	for _, tag := range strings.Fields(existing) {
		if releaseNumber(tag, prefix) > 0 {
			return tag, false, nil
		}
	}
	all, err := repo.Git(dir, "tag", "--list")
	if err != nil {
		return "", false, err
	}
	last := 0
	for _, tag := range strings.Fields(all) {
		last = max(last, releaseNumber(tag, prefix))
	}
	tag := prefix + strconv.Itoa(last+1)
	message := fmt.Sprintf("%s release %s", manifest.App, manifest.ID())
	_, err = repo.Git(dir, "tag", "--annotate", "--message", message, tag, revision)
	if err != nil {
		return "", false, err
	}
	return tag, true, nil
}

// OnThisMachine identifies local-only test deployments, which skip tagging.
func OnThisMachine(app config.App, names []string) bool {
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

// releaseNumber returns zero for unrelated tags.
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
