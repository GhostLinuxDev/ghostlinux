package app

import (
	"fmt"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// builtTag is the release tag this GoHost was built at, such as r2026.12.8,
// which the Makefile sets when it builds at exactly that tag with no
// changes, as a release's build is. It is empty for any other build.
var builtTag string

// builtRelease returns the release this GoHost was built as, or the zero
// version for a build at no release tag. The update client takes it for the
// release a node runs when the node booted files that no release it
// installed gave it, such as an image's, so that such a node never takes an
// older release from its channel.
func builtRelease(tag string) (release.Version, error) {
	if tag == "" {
		return release.Version{}, nil
	}
	if !strings.HasPrefix(tag, "r") {
		return release.Version{}, fmt.Errorf("the release tag %q GoHost was built at does not start with r", tag)
	}
	version, err := release.ParseVersion(strings.TrimPrefix(tag, "r"))
	if err != nil {
		return release.Version{}, fmt.Errorf("the release tag %q GoHost was built at: %w", tag, err)
	}
	return version, nil
}
