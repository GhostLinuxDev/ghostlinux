package app

import (
	"fmt"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

// Make sets builtTag only for clean builds exactly at a release tag.
var builtTag string

// Use the build's release as a downgrade floor for image boots without installed
// release metadata. Untagged builds return the zero version.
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
