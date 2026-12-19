package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// TestReleaseReview signs only a release whose tag is signed, whose commit is
// on main and whose commits since the last release are signed by a trusted key
// or confirmed by the user.
func TestReleaseReview(t *testing.T) {
	root, secrets := releaseCheckout(t)
	git := func(args ...string) string {
		t.Helper()
		output, err := repo.Git(root, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(output)
	}
	commit := func(text, message string) {
		t.Helper()
		writeText(t, filepath.Join(root, "README.md"), text)
		git("commit", "--quiet", "-a", "-m", message)
	}
	hub := githubtest.New()
	builds := 0
	built := buildRelease(root, &builds)
	var out strings.Builder
	verify := func(number int) error {
		t.Helper()
		version := release.Version{Year: 2026, Month: 12, N: number}
		hub.Builds[version.Tag()] = builtFiles
		builds = 0
		out.Reset()
		return verifyRelease(root, secrets, version, "", built, hub, &out)
	}
	refused := func(name string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error with %q", name, err, want)
		}
		if builds != 0 || config.Exists(filepath.Join(root, releaseOutput, systemrelease.ManifestFile)) {
			t.Errorf("%s: built or signed", name)
		}
	}

	commit("third\n", "third")
	git("tag", "r2026.12.3")
	refused("a tag with no signature", verify(3), "the signature of tag r2026.12.3")

	git("update-ref", "refs/tags/r2026.12.4", "refs/tags/r2026.12.2")
	refused("another release's signed tag", verify(4), `signed as "r2026.12.2"`)

	git("checkout", "--quiet", "-b", "side")
	commit("side\n", "side")
	git("tag", "-s", "-m", "side", "r2026.12.5")
	git("checkout", "--quiet", "main")
	refused("a commit not on main", verify(5), "not on main")

	// A key the user's git does not trust.
	allowed := git("config", "gpg.ssh.allowedSignersFile")
	git("config", "gpg.ssh.allowedSignersFile", "/dev/null")
	refused("a key git does not trust", verify(2), "the signature of tag r2026.12.2")
	git("config", "gpg.ssh.allowedSignersFile", allowed)

	// Signed commits are not asked about. The count starts at the last release
	// signed, not at the unsigned tags since.
	git("tag", "--delete", "r2026.12.5")
	commit("fourth\n", "fourth")
	git("tag", "-s", "-m", "Release 2026.12.6", "r2026.12.6")
	err := verify(6)
	if err != nil || builds != 1 || !strings.Contains(out.String(), "The 2 commits since r2026.12.2 are all signed by keys you trust.\n") {
		t.Fatalf("signed commits: %v, %d builds:\n%s", err, builds, out.String())
	}
	err = os.Remove(filepath.Join(root, releaseOutput, systemrelease.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}

	// One that is not signed is listed alone, with no control codes.
	commit("fifth\n", "fifth")
	git("config", "commit.gpgSign", "false")
	commit("sixth\n", "sixth \x1b[2Khidden")
	git("tag", "-s", "-m", "Release 2026.12.7", "r2026.12.7")
	refused("no terminal", verify(7), "no terminal")
	for _, answer := range []string{"", "no", "y"} {
		passphrase.AskLine = func(string) (string, error) { return answer, nil }
		refused(fmt.Sprintf("the answer %q", answer), verify(7), "not confirmed")
	}
	passphrase.AskLine = func(string) (string, error) { return "yes", nil }
	err = verify(7)
	if err != nil || builds != 1 {
		t.Fatalf("verify: %v, %d builds", err, builds)
	}
	text := out.String()
	for _, want := range []string{"Of the 2 commits since r2026.12.6, 1 are not signed", "Test: sixth ?[2Khidden\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the list lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Test: fifth") || strings.Contains(text, "\x1b") {
		t.Errorf("the list holds a signed commit or a control code:\n%s", text)
	}
}
