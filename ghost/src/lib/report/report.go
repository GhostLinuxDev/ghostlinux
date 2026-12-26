// Package report formats node status, logs and releases for ghost.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// HostStatus represents one host in a multi-host JSON response.
type HostStatus struct {
	Host string `json:"host"`
	nodeclient.Status
}

// PrintResults emits an array unless a host was explicitly selected.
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

// Logs strips untrusted control characters and prints the last limit lines, or all
// for zero.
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

// ShortRelease trims full IDs to 12 rollback-compatible characters and preserves
// other names.
func ShortRelease(id string) string {
	if len(id) == 64 {
		return id[:12]
	}
	return OrNone(id)
}

// KernelName includes the hash and release when available.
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
