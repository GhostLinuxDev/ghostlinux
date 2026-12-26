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

// CheckSource requires a signed tag on GitHub main. Matching CI alone is
// insufficient because CI builds any tag.
func CheckSource(root string, version release.Version, commit string) error {
	err := checkTag(root, version)
	if err != nil {
		return err
	}
	_, err = Git(root, "fetch", "--quiet", "--no-tags", "origin", "+refs/heads/main:"+originMain)
	if err != nil {
		return err
	}
	// Distinguish divergence from Git errors by counting missing commits.
	missing, err := Git(root, "rev-list", "--count", commit, "^"+originMain)
	if err != nil {
		return err
	}
	if strings.TrimSpace(missing) != "0" {
		return fmt.Errorf("the commit of %s is not on main", version.Tag())
	}
	return nil
}

// Verify both signer and signed tag name because a signed tag can be republished
// under another name.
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

// An untrusted tag could hide commits by shortening the review range.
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

// ReviewCommits requires confirmation for commits since the previous release
// without a locally trusted signature, including GitHub web signatures.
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

// Replace control characters so commit messages cannot hide review output.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, text)
}

// BuildAtTag builds at the tagged commit and restores the original branch or
// detached HEAD even on failure.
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
