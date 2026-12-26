// Package report prints what ghost's commands found on a node: its status,
// its recent logs, and the releases and files it runs, named for a person to
// read.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// HostStatus is one host's status in the JSON of a command that acted on
// every host. A command given --host prints that host's status alone.
type HostStatus struct {
	Host string `json:"host"`
	nodeclient.Status
}

// PrintResults writes the hosts reached so far. Only an explicit host
// selection gives a single object, even if there is just one host.
func PrintResults(w io.Writer, results []HostStatus, host string) error {
	if len(results) == 0 {
		return nil
	}
	if host != "" {
		return json.NewEncoder(w).Encode(results[0].Status)
	}
	return json.NewEncoder(w).Encode(results)
}

// Print writes a host's releases and recent logs after a change.
func Print(status nodeclient.Status) {
	fmt.Printf("Current: %s; previous: %s\n", ShortRelease(status.Current), ShortRelease(status.Previous))
	Logs(os.Stdout, status.Logs, LogLines)
}

// LogLines is how many log lines deploy, rollback and status show.
const LogLines = 20

// Logs writes the last limit lines, or all of them when limit is zero.
// App output is untrusted, so control characters are removed.
func Logs(w io.Writer, lines []string, limit int) {
	if len(lines) == 0 {
		return
	}
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	fmt.Fprintln(w, "Recent logs:")
	for _, line := range lines {
		fmt.Fprintf(w, "  %s\n", terminal.Clean(line))
	}
}

// OrNone names a release that a status leaves empty.
func OrNone(release string) string {
	if release == "" {
		return "none"
	}
	return release
}

// ShortRelease gives a release ID by its first 12 characters, which ghost
// rollback -to accepts, or none. A name that is not a full ID is kept.
func ShortRelease(id string) string {
	if len(id) == 64 {
		return id[:12]
	}
	return OrNone(id)
}

// KernelName names a kernel by its release, where the node gave one, and
// its hash.
func KernelName(release, hash string) string {
	if release == "" {
		return hash
	}
	return "Linux " + release + ", " + hash
}

// Short shortens a hash for a person to read.
func Short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return OrNone(hash)
}
