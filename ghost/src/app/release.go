package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// ghost release
// verify, publish and promote check, publish and move a GoHost release, in
// the ghostlinux checkout, with the operator's deploy key and key list. It
// keeps a log of what it prints in the checkout's output/log, beside the logs
// make writes. command is the whole command line, to head the log.
func runRelease(log *outputlog.Log, command []string, subcommand string, args []string, options releaseOptions) error {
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
	root, err := systemrelease.BuiltFile(dir, "")
	if err != nil {
		return exit.Usage(err)
	}
	root = filepath.Clean(root)
	if repo.Module(root) != repo.Ghost {
		return exit.Usage(fmt.Errorf("run ghost release in the ghostlinux checkout, not in %s", root))
	}
	log.Start(filepath.Join(root, "output", "log"), command)
	secrets, err := operator.Dir()
	if err != nil {
		return exit.Failed(err)
	}
	host := github.Releases{Dir: root}
	switch subcommand {
	case "verify":
		err = systemrelease.Verify(root, secrets, version, options.ghost, makeReleaseHashes(root), host, os.Stdout)
	case "publish":
		err = systemrelease.Publish(root, secrets, version, channel, host, os.Stdout)
	case "promote":
		err = systemrelease.Promote(secrets, channel, version, host, os.Stdout)
	default:
		return usage
	}
	if err != nil {
		return exit.Failed(err)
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
