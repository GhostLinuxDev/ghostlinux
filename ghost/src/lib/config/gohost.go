package config

import (
	"fmt"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	serviceconfig "github.com/ghostlinuxdev/ghostlinux/src/lib/config"
)

// Only enrol sends GoHost settings. Deploy must never expose them to the app.
const gohostFileName = "secrets/gohost.env"

// LOGD_URL sets the event endpoint unless overridden by log_url or the host is
// manual. LOGD_KEY authorizes writes to <app>.gohost.
var gohostConfigNames = []string{"LOGD_URL", "LOGD_KEY"}

// ReadGohost rejects unknown settings and returns no values for a missing file.
func ReadGohost(dir string) (map[string]string, error) {
	data, _, err := readPrivateFile(dir, gohostFileName)
	if err != nil {
		return nil, err
	}
	values := serviceconfig.Parse(string(data))
	for name := range values {
		if !slices.Contains(gohostConfigNames, name) {
			return nil, exit.Usage(fmt.Errorf("%s: unknown name %s; it may hold %v", gohostFileName, name, gohostConfigNames))
		}
	}
	return values, nil
}
