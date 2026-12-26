package repo

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// originMain is the checkout's copy of main as it is on GitHub.
const originMain = "refs/remotes/origin/main"

// CheckSource returns nil if the release's tag is signed and its commit is on
// main on GitHub. CI builds whatever is tagged, so a build that matches CI's
// does not show where the code came from.
func CheckSource(root string, version release.Version, commit string) error {
	err := checkTag(root, version)
	if err != nil {
		return err
	}
	_, err = Git(root, "fetch", "--quiet", "--no-tags", "origin", "+refs/heads/main:"+originMain)
	if err != nil {
		return err
	}
	// With --is-ancestor git would report no and a failure alike as errors,
	// so this counts the tag's commits that main lacks.
	missing, err := Git(root, "rev-list", "--count", commit, "^"+originMain)
	if err != nil {
		return err
	}
	if strings.TrimSpace(missing) != "0" {
		return fmt.Errorf("the commit of %s is not on main", version.Tag())
	}
	return nil
}

// checkTag returns nil if the release's tag is signed by a key this
// machine's git trusts, and was signed as that tag: a signed tag can be
// pushed again under another name.
func checkTag(root string, version release.Version) error {
	tag := version.Tag()
	_, err := Git(root, "verify-tag", tag)
	if err != nil {
		return fmt.Errorf("the signature of tag %s: %w", tag, err)
	}
	signed, err := Git(root, "for-each-ref", "--format=%(tag)", "refs/tags/"+tag)
	if err != nil {
		return err
	}
	signed = strings.TrimSpace(signed)
	if signed != tag {
		return fmt.Errorf("tag %s was signed as %q", tag, signed)
	}
	return nil
}

// previousRelease returns the tag of the newest release before version, or ""
// if there is none. It passes over a tag that checkTag refuses, as one pushed
// by someone else would hide the commits before it from ReviewCommits.
func previousRelease(root string, version release.Version) (string, error) {
	tags, err := Git(root, "tag", "--list", "r*")
	if err != nil {
		return "", err
	}
	var previous release.Version
	for _, tag := range strings.Fields(tags) {
		found, err := release.ParseVersion(strings.TrimPrefix(tag, "r"))
		if err != nil || found.Compare(version) >= 0 || found.Compare(previous) <= 0 {
			continue
		}
		err = checkTag(root, found)
		if err != nil {
			continue
		}
		previous = found
	}
	if previous.IsZero() {
		return "", nil
	}
	return previous.Tag(), nil
}

// ReviewCommits returns nil if every commit since the release before version is
// signed by a key this machine's git trusts. It lists any that are not, and
// returns nil only if the user says yes to them. GitHub signs commits made on
// its website with a key of its own, so those are listed too.
func ReviewCommits(root string, version release.Version, commit string, out io.Writer) error {
	previous, err := previousRelease(root, version)
	if err != nil {
		return err
	}
	commits, since := commit, "up to "+version.Tag()
	if previous != "" {
		commits, since = previous+".."+commit, "since "+previous
	}
	// Git gives G only for a good signature by a trusted key.
	list, err := Git(root, "log", "--no-show-signature", "--format=%G? %h %as %an: %s", commits)
	if err != nil {
		return err
	}
	count := 0
	var untrusted []string
	for line := range strings.Lines(list) {
		count++
		signature, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if signature != "G" {
			untrusted = append(untrusted, printable(rest))
		}
	}
	if len(untrusted) == 0 {
		fmt.Fprintf(out, "The %d commits %s are all signed by keys you trust.\n", count, since)
		return nil
	}
	fmt.Fprintf(out, "Of the %d commits %s, %d are not signed by a key you trust:\n\n", count, since, len(untrusted))
	for _, line := range untrusted {
		fmt.Fprintf(out, "  %s\n", line)
	}
	fmt.Fprintf(out, "\nRead one with: git show <commit>\n")
	answer, err := passphrase.AskLine(fmt.Sprintf("Have you read these commits? Type yes to build and sign release %s: ", version))
	if err != nil {
		return fmt.Errorf("the release is not signed, as it has commits not signed by a key you trust: %w", err)
	}
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not signed: the commits were not confirmed")
	}
	return nil
}

// printable returns text with characters that do not print replaced, as a
// commit message could otherwise use a terminal's control codes to hide lines
// of the list.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, text)
}

// BuildAtTag runs build in the checkout at root with commit, the tag's,
// checked out. A checkout at head, another commit, is checked out at the tag
// first and returned to its branch, or to head if it was on none, afterwards,
// whether or not the build succeeded.
func BuildAtTag(root, tag, commit, head string, build func() error, out io.Writer) error {
	if head == commit {
		fmt.Fprintf(out, "Building %s here with make release-hashes, to compare with CI's build.\n", tag)
		return build()
	}
	back := head
	branch, err := Git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err == nil {
		back = strings.TrimSpace(branch)
	}
	_, err = Git(root, "checkout", "--quiet", "--detach", commit)
	if err != nil {
		return fmt.Errorf("check out %s: %w", tag, err)
	}
	fmt.Fprintf(out, "Checked out %s. Building it here with make release-hashes, to compare with CI's build.\n", tag)
	built := build()
	_, err = Git(root, "checkout", "--quiet", back)
	if err != nil {
		err = fmt.Errorf("the checkout is left at %s: return it to %s yourself: %w", tag, back, err)
		return errors.Join(built, err)
	}
	fmt.Fprintf(out, "Returned the checkout to %s.\n", back)
	return built
}
