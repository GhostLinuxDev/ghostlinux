package hosts

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/report"
)

// Run runs restart or upgrade in order, stopping on the first error.
// Both commands always report a JSON array, including for a single host.
func Run[T interface{ Print() }](names []string, asJSON bool, run func(string) (T, error)) error {
	var results []T
	var runErr error
	for _, host := range names {
		result, err := run(host)
		if err != nil {
			runErr = fmt.Errorf("%s: %w", host, err)
			break
		}
		if asJSON {
			results = append(results, result)
		} else {
			result.Print()
		}
	}
	if len(results) > 0 {
		err := json.NewEncoder(os.Stdout).Encode(results)
		if err != nil {
			return err
		}
	}
	return runErr
}

// RunForStatus reports successful hosts even if a later one fails.
func (options Options) RunForStatus(app config.App, out io.Writer, run func(string, bool) (nodeclient.Status, error)) error {
	names, err := options.Targets(app)
	if err != nil {
		return err
	}
	var results []report.HostStatus
	for _, name := range names {
		var status nodeclient.Status
		status, err = run(name, len(names) > 1)
		if err != nil {
			if len(names) > 1 {
				err = fmt.Errorf("%s: %w", name, err)
			}
			break
		}
		if options.JSON {
			results = append(results, report.HostStatus{Host: name, Status: status})
		}
	}
	if options.JSON {
		writeErr := report.PrintResults(out, results, options.Host)
		if writeErr != nil {
			return writeErr
		}
	}
	return err
}
