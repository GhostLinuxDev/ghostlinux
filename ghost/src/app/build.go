package app

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
)

// ghost build
// Builds the app and its signed release, and says what it built, or prints
// its manifest as JSON.
func runBuild(dir string, app config.App, noSign, verbose, asJSON bool) error {
	manifest, err := appbuild.Build(dir, app, noSign, verbose)
	if err != nil {
		return err
	}
	if asJSON {
		// The manifest, with the release's ID beside it.
		return json.NewEncoder(os.Stdout).Encode(struct {
			appbuild.Manifest
			Release string `json:"release"`
		}{manifest, manifest.ID()})
	}
	fmt.Printf("Built %s (release %s, %d bytes)\n", appbuild.Binary, report.ShortRelease(manifest.ID()), manifest.Size)
	return nil
}
