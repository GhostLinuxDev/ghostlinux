package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// showStatus shows the status of each host in turn, and stops at the first
// it cannot read.
func showStatus(dir string, config appConfig, options deployOptions) error {
	names, err := targetHosts(config, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return commandError{2, fmt.Errorf("--timeout must be positive")}
	}
	var results []hostStatus
	var statusErr error
	for _, name := range names {
		status, err := hostStatusOf(dir, config, name, options)
		if err != nil {
			statusErr = err
			if len(names) > 1 {
				statusErr = fmt.Errorf("%s: %w", name, err)
			}
			break
		}
		results = append(results, hostStatus{name, status})
	}
	if options.asJSON && len(results) != 0 {
		var output any = results
		if options.host != "" {
			output = results[0].deployStatus
		}
		err = json.NewEncoder(os.Stdout).Encode(output)
		if err != nil {
			return err
		}
	}
	return statusErr
}

// hostStatusOf reads one host's status, and prints it unless the output is
// JSON, which the caller prints for every host together.
func hostStatusOf(dir string, config appConfig, host string, options deployOptions) (deployStatus, error) {
	var status deployStatus
	target := config.Hosts[host]
	client, err := newDeployClient(dir, config, host, target.Address, options.verbose)
	if err != nil {
		return status, err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()

	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return status, err
	}
	err = servesApp(host, status.App, config.Name)
	if err != nil {
		return status, err
	}
	status.Nonce = ""
	status.Releases, err = client.releaseIDs(ctx)
	if err != nil {
		return status, err
	}
	now := time.Now()
	if client.peer != nil {
		status.CertificateExpires = &client.peer.NotAfter
	}
	if options.asJSON {
		return status, nil
	}
	kind := ""
	if status.Kind == kindService || status.Kind == kindHelper {
		kind = status.Kind + " "
	}
	fmt.Printf("%s%s on %s (%s)\n", kind, status.App, host, target.Address)
	if status.Kind == kindHelper {
		// A helper never runs: this is the release an app that lists it gets.
		fmt.Printf("  Selected:  %s\n", orNone(status.Current))
	} else {
		fmt.Printf("  Running:   %s\n", orNone(status.Current))
	}
	if status.StartupError != "" {
		fmt.Printf("  Startup:   %s\n", terminal.Clean(status.StartupError))
	}
	if status.Selected != "" && status.Selected != status.Current {
		if status.Activation.State == "pending_restart" {
			fmt.Printf("  Pending reboot: %s\n", status.Selected)
		} else {
			fmt.Printf("  Selected:  %s\n", status.Selected)
		}
	}
	fmt.Printf("  Previous:  %s\n", orNone(status.Previous))
	others := otherReleases(status)
	if len(others) != 0 {
		fmt.Printf("  Kept:      %s\n", strings.Join(others, ", "))
	}
	fmt.Printf("  State:     %s\n", status.Activation.State)
	if status.Restarts != nil {
		fmt.Printf("  Restarts:  %d since activation or boot\n", *status.Restarts)
	}
	if status.Activation.StartedAt != nil {
		fmt.Printf("  Attempt:   %s at %s\n", status.Activation.SHA256, status.Activation.StartedAt.Format(time.RFC3339))
	}
	if status.Activation.HealthPath != "" {
		fmt.Printf("  Health:    %s\n", status.Activation.HealthPath)
	}
	if status.Activation.FinishedAt != nil {
		fmt.Printf("  Finished:  %s\n", status.Activation.FinishedAt.Format(time.RFC3339))
	}
	if status.Activation.Error != "" {
		fmt.Printf("  Detail:    %s\n", status.Activation.Error)
	}
	local, err := localBuild(dir)
	if err != nil {
		return status, err
	}
	if local != "" {
		fmt.Printf("  Local:     %s (%s)\n", local, localPlace(local, status))
	}
	if client.peer != nil {
		renewal := ""
		if renewalDue(client.peer, now) {
			renewal = "; the next ghost deploy renews it"
		}
		fmt.Printf("  Cert:      expires %s, in %d days%s\n", client.peer.NotAfter.Format("2 January 2006"), daysLeft(client.peer, now), renewal)
	}
	if status.Trust != nil {
		for _, line := range trustLines(*status.Trust) {
			fmt.Printf("  %s\n", line)
		}
	}
	if status.GoHost != "" {
		fmt.Printf("  GoHost:    %s\n", status.GoHost)
	}
	if status.Kernel != "" {
		fmt.Printf("  Kernel:    %s\n", kernelName(status.KernelRelease, status.Kernel))
	}
	if status.Updates != nil {
		fmt.Printf("  Updates:   %s\n", updatesLine(*status.Updates))
	}
	if status.Disk != nil {
		fmt.Printf("  Disk:      %s free of %s\n", mebibytes(status.Disk.Free), mebibytes(status.Disk.Size))
		if len(status.Disk.Used) != 0 {
			fmt.Printf("  Used:      %s\n", diskUsed(*status.Disk))
		}
	}
	// On a public address the failed handshakes are mostly scanners, so they
	// are shown only with -v.
	for _, port := range []string{"https", "deploy"} {
		failed, ok := status.FailedHandshakes[port]
		if ok && options.verbose {
			fmt.Printf("  TLS:       %s\n", handshakeLine(port, failed))
		}
	}
	names := make([]string, 0, len(status.Services))
	for name := range status.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("  Service:   %s %s\n", name, status.Services[name])
	}
	names = names[:0]
	for name := range status.Helpers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("  Helper:    %s %s\n", name, status.Helpers[name])
	}
	printLogs(os.Stdout, status.Logs, resultLogLines)
	return status, nil
}

// failedHandshakes counts the TLS handshakes from clients that failed on one
// port of a node since it booted, and keeps the last.
type failedHandshakes struct {
	Failed uint64    `json:"failed"`
	Last   string    `json:"last"`
	LastAt time.Time `json:"last_at"`
}

// handshakeLine describes the failed handshakes on port for ghost status.
// trustLines describes what a node trusts and which key it is, a line each.
func trustLines(trust nodeTrust) []string {
	var lines []string
	if trust.NodeKey != "" {
		lines = append(lines, fmt.Sprintf("Node key:  %s (%s)", trust.NodeKey, trust.NodeKeyKind))
	}
	if trust.CertificateSigner != "" {
		lines = append(lines, fmt.Sprintf("Signed by: %s", trust.CertificateSigner))
	}
	for _, list := range trust.Lists {
		lines = append(lines, fmt.Sprintf("Keys:      %s list version %d, roots %s", list.List, list.Version, strings.Join(list.Roots, ", ")))
	}
	return lines
}

func handshakeLine(port string, failed failedHandshakes) string {
	name := "HTTPS"
	if port == "deploy" {
		name = "the deploy API"
	}
	return fmt.Sprintf("%d failed client handshakes on %s since boot, the last at %s from %s",
		failed.Failed, name, failed.LastAt.Format(time.RFC3339), terminal.Clean(failed.Last))
}

// releaseIDs returns the IDs of the releases the host keeps, sorted.
func (client *deployClient) releaseIDs(ctx context.Context) ([]string, error) {
	var list struct {
		Releases []struct {
			ID string `json:"id"`
		} `json:"releases"`
	}
	err := client.request(ctx, http.MethodGet, "/v1/releases", "", nil, &list)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list.Releases))
	for _, release := range list.Releases {
		ids = append(ids, release.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

// otherReleases returns the releases the host keeps that are not running,
// selected or previous.
func otherReleases(status deployStatus) []string {
	var others []string
	for _, id := range status.Releases {
		if id != status.Current && id != status.Selected && id != status.Previous {
			others = append(others, id)
		}
	}
	return others
}

// localBuild returns the SHA-256 of the release in the app's bin folder, or
// "" when there is none.
func localBuild(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "bin", "manifest.json"))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var manifest releaseManifest
	err = json.Unmarshal(data, &manifest)
	if err != nil {
		return "", fmt.Errorf("read local release manifest: %w", err)
	}
	return manifest.SHA256, nil
}

// localPlace says where the local build is on the host.
func localPlace(local string, status deployStatus) string {
	switch local {
	case status.Current:
		return "running"
	case status.Selected:
		return "selected"
	case status.Previous:
		return "previous"
	}
	return "not on this host"
}

// mebibytes gives a size in bytes as MiB, to one decimal place.
func mebibytes(size int64) string {
	return fmt.Sprintf("%.1f MiB", float64(size)/(1<<20))
}

// diskUsed says what each part of a node's boot disk uses, such as
// "releases 29.2 MiB, services 14.6 MiB, boot 6.3 MiB".
func diskUsed(disk diskSpace) string {
	parts := make([]string, 0, len(disk.Used))
	for _, part := range disk.Used {
		parts = append(parts, part.Name+" "+mebibytes(part.Bytes))
	}
	return strings.Join(parts, ", ")
}

// updatesLine says what a node's update client knows: the release it runs,
// its channel and window, and what it last saw.
func updatesLine(u nodeUpdates) string {
	running := "files from no release"
	switch {
	case u.Running != "":
		running = "release " + u.Running
	case u.Build != "":
		running = "build " + u.Build
	}
	if u.Channel == settings.ChannelNone {
		return running + "; automatic upgrades are off"
	}
	line := fmt.Sprintf("%s; follows %s, window %s UTC", running, u.Channel, u.Window)
	switch {
	case u.LastCheck == nil:
		line += "; not checked yet"
	case u.LastSuccess == nil || u.LastSuccess.Before(*u.LastCheck):
		line += fmt.Sprintf("; the last check, %s, failed", u.LastCheck.UTC().Format("2 Jan 15:04"))
	case u.Newest != "":
		line += fmt.Sprintf("; %s names %s, checked %s", u.Channel, u.Newest, u.LastCheck.UTC().Format("2 Jan 15:04"))
	}
	if u.Staged != "" {
		line += "; " + u.Staged + " is staged for the window"
	}
	if u.Failed != "" {
		line += "; fell back from " + u.Failed
	}
	return line
}
