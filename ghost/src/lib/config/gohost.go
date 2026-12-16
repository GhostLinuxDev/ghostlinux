package config

import (
	"fmt"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	serviceconfig "github.com/ghostlinuxdev/ghostlinux/src/lib/config"
)

// gohostFileName holds GoHost's own settings for the app's nodes, relative
// to the app's folder. ghost enrol sends them as node settings. ghost deploy
// never sends this file, so the app cannot read what it holds.
const gohostFileName = "secrets/gohost.env"

// gohostConfigNames are the names gohost.env may hold:
//
//   - LOGD_URL is where GoHost posts its events. A host entry's log_url
//     replaces it for that host, and a manual host gets none from here.
//   - LOGD_KEY is GoHost's bearer key there, a send key for the source
//     <app>.gohost.
var gohostConfigNames = []string{"LOGD_URL", "LOGD_KEY"}

// ReadGohost returns the values in the app's gohost.env, and none when
// it has no such file. A name it does not know is refused, so that a setting
// spelt wrongly is not left out without a word.
func ReadGohost(dir string) (map[string]string, error) {
	data, found, err := readPrivateFile(dir, gohostFileName)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]string{}, nil
	}
	values := serviceconfig.Parse(string(data))
	for name := range values {
		if !slices.Contains(gohostConfigNames, name) {
			return nil, exit.Usage(fmt.Errorf("%s: unknown name %s; it may hold %v", gohostFileName, name, gohostConfigNames))
		}
	}
	return values, nil
}
