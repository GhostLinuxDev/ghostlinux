package app

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
)

// ghost version
// Prints ghost's version and the Git revision it was built from, or with
// asJSON the same as JSON.
func runVersion(asJSON bool) error {
	release := struct {
		Version  string `json:"version"`
		Revision string `json:"revision,omitempty"`
		Dirty    bool   `json:"dirty"`
	}{Version: "devel"}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			release.Version = info.Main.Version
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				release.Revision = setting.Value
			case "vcs.modified":
				release.Dirty = setting.Value == "true"
			}
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(release)
	}
	fmt.Print("ghost ", release.Version)
	if release.Revision != "" {
		fmt.Printf(" (%s", release.Revision)
		if release.Dirty {
			fmt.Print(", dirty")
		}
		fmt.Print(")")
	}
	fmt.Println()
	return nil
}
