package report

import (
	"crypto/x509"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// View is what ghost status prints for one host.
type View struct {
	Host, Address string
	Status        nodeclient.Status
	// Local is the ID of the release in the app's bin folder, if any.
	Local string
	// Peer is the node's certificate, if the connection had one.
	Peer *x509.Certificate
	Now  time.Time
}

// title is the first line of a host's status.
func title(v View) string {
	kind := ""
	if v.Status.Kind == config.KindService || v.Status.Kind == config.KindHelper {
		kind = v.Status.Kind + " "
	}
	return fmt.Sprintf("%s%s on %s (%s)", kind, v.Status.App, v.Host, v.Address)
}

// PrintStatus prints what a quick look at a host needs: the app's state and
// releases, the system and its updates, and the disk. Lines that say
// something is wrong, such as a startup error, restarts or a certificate
// due for renewal, appear only then. Releases are shown by the first 12
// characters of their IDs, which ghost rollback -to accepts.
func PrintStatus(w io.Writer, v View) {
	status := v.Status
	fmt.Fprintln(w, title(v))
	if status.StartupError != "" {
		fmt.Fprintf(w, "  Startup:   %s\n", terminal.Clean(status.StartupError))
	}
	state := status.Activation.State
	if status.Restarts != nil && *status.Restarts > 0 {
		state += fmt.Sprintf(", %d restarts since activation or boot", *status.Restarts)
	}
	fmt.Fprintf(w, "  State:     %s\n", state)
	if status.Activation.Error != "" {
		fmt.Fprintf(w, "  Detail:    %s\n", status.Activation.Error)
	}
	printReleases(w, v, false)
	if v.Local != "" && v.Local != status.Current {
		fmt.Fprintf(w, "  Local:     %s (%s)\n", ShortRelease(v.Local), localPlace(v.Local, status))
	}
	printCertificate(w, v, false)
	system := systemLine(status)
	if system != "" {
		fmt.Fprintf(w, "  System:    %s\n", system)
	}
	if status.Updates != nil {
		fmt.Fprintf(w, "  Updates:   %s\n", updatesLine(*status.Updates, false))
	}
	printDisk(w, status.Disk)
	if status.Volume != nil {
		fmt.Fprintf(w, "  Volume:    %s\n", volumeLine(*status.Volume))
	}
	Logs(w, status.Logs, LogLines)
}

// volumeLine is a volume's name, with its free space and size once the node
// has mounted it.
func volumeLine(volume nodeclient.Volume) string {
	name := terminal.Clean(volume.Name)
	if volume.Size == 0 {
		return name
	}
	return fmt.Sprintf("%s, %s free of %s", name, mebibytes(volume.Free), mebibytes(volume.Size))
}

// PrintFullStatus prints everything ghost status knows about a host, for
// ghost status -v.
func PrintFullStatus(w io.Writer, v View) {
	status := v.Status
	fmt.Fprintln(w, title(v))
	printReleases(w, v, true)
	others := otherReleases(status)
	if len(others) != 0 {
		fmt.Fprintf(w, "  Kept:      %s\n", strings.Join(others, ", "))
	}
	fmt.Fprintf(w, "  State:     %s\n", status.Activation.State)
	if status.Restarts != nil {
		fmt.Fprintf(w, "  Restarts:  %d since activation or boot\n", *status.Restarts)
	}
	if status.Activation.StartedAt != nil {
		fmt.Fprintf(w, "  Attempt:   %s at %s\n", status.Activation.SHA256, status.Activation.StartedAt.Format(time.RFC3339))
	}
	if status.Activation.HealthPath != "" {
		fmt.Fprintf(w, "  Health:    %s\n", status.Activation.HealthPath)
	}
	if status.Activation.FinishedAt != nil {
		fmt.Fprintf(w, "  Finished:  %s\n", status.Activation.FinishedAt.Format(time.RFC3339))
	}
	if status.Activation.Error != "" {
		fmt.Fprintf(w, "  Detail:    %s\n", status.Activation.Error)
	}
	if v.Local != "" {
		fmt.Fprintf(w, "  Local:     %s (%s)\n", v.Local, localPlace(v.Local, status))
	}
	printCertificate(w, v, true)
	if status.Trust != nil {
		for _, line := range trustLines(*status.Trust) {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	if status.GoHost != "" {
		fmt.Fprintf(w, "  GoHost:    %s\n", status.GoHost)
	}
	if status.Kernel != "" {
		fmt.Fprintf(w, "  Kernel:    %s\n", KernelName(status.KernelRelease, status.Kernel))
	}
	if status.Updates != nil {
		fmt.Fprintf(w, "  Updates:   %s\n", updatesLine(*status.Updates, true))
	}
	printDisk(w, status.Disk)
	for _, port := range []string{"https", "deploy"} {
		failed, ok := status.FailedHandshakes[port]
		if ok {
			fmt.Fprintf(w, "  TLS:       %s\n", handshakeLine(port, failed))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(status.Services)) {
		fmt.Fprintf(w, "  Service:   %s %s\n", name, status.Services[name])
	}
	for _, name := range slices.Sorted(maps.Keys(status.Helpers)) {
		fmt.Fprintf(w, "  Helper:    %s %s\n", name, status.Helpers[name])
	}
	Logs(w, status.Logs, LogLines)
}

// printReleases keeps full IDs in verbose output and marks a local build
// inline in the summary. Helpers are selected for use by an app, never run.
func printReleases(w io.Writer, v View, full bool) {
	status := v.Status
	format := ShortRelease
	if full {
		format = OrNone
	}
	running := format(status.Current)
	if !full && v.Local != "" && v.Local == status.Current {
		running += " (local build)"
	}
	if status.Kind == config.KindHelper {
		fmt.Fprintf(w, "  Selected:  %s\n", running)
	} else {
		fmt.Fprintf(w, "  Running:   %s\n", running)
	}
	if full && status.StartupError != "" {
		fmt.Fprintf(w, "  Startup:   %s\n", terminal.Clean(status.StartupError))
	}
	if status.Selected != "" && status.Selected != status.Current {
		if status.Activation.State == "pending_restart" {
			fmt.Fprintf(w, "  Pending reboot: %s\n", format(status.Selected))
		} else {
			fmt.Fprintf(w, "  Selected:  %s\n", format(status.Selected))
		}
	}
	fmt.Fprintf(w, "  Previous:  %s\n", format(status.Previous))
}

func printCertificate(w io.Writer, v View, full bool) {
	if v.Peer == nil {
		return
	}
	renewal := ""
	if nodeclient.RenewalDue(v.Peer, v.Now) {
		renewal = "; the next ghost deploy renews it"
	} else if !full {
		return
	}
	fmt.Fprintf(w, "  Cert:      expires %s, in %d days%s\n", v.Peer.NotAfter.Format("2 January 2006"), nodeclient.DaysLeft(v.Peer, v.Now), renewal)
}

func printDisk(w io.Writer, disk *nodeclient.DiskSpace) {
	if disk != nil {
		fmt.Fprintf(w, "  Disk:      %s free of %s\n", mebibytes(disk.Free), mebibytes(disk.Size))
		if len(disk.Used) != 0 {
			fmt.Fprintf(w, "  Used:      %s\n", diskUsed(*disk))
		}
	}
}

// systemLine names the Ghost Linux release and the kernel a node runs, such
// as "release 2026.12.5, Linux 7.3.8".
func systemLine(status nodeclient.Status) string {
	var parts []string
	switch {
	case status.Updates != nil && status.Updates.Running != "":
		parts = append(parts, "release "+status.Updates.Running)
	case status.Updates != nil && status.Updates.Build != "":
		parts = append(parts, "build "+status.Updates.Build)
	case status.GoHost != "":
		parts = append(parts, "GoHost "+Short(status.GoHost))
	}
	if status.KernelRelease != "" {
		parts = append(parts, "Linux "+status.KernelRelease)
	}
	return strings.Join(parts, ", ")
}

// updatesLine includes the running release and check details in verbose
// output. In the summary systemLine already names the running release.
func updatesLine(u nodeclient.Updates, full bool) string {
	line := ""
	if full {
		switch {
		case u.Running != "":
			line = "release " + u.Running + "; "
		case u.Build != "":
			line = "build " + u.Build + "; "
		default:
			line = "files from no release; "
		}
	}
	if u.Channel == settings.ChannelNone {
		return line + "automatic upgrades are off"
	}
	line += fmt.Sprintf("follows %s, window %s UTC", u.Channel, u.Window)
	switch {
	case u.LastCheck == nil:
		line += "; not checked yet"
	case u.LastSuccess == nil || u.LastSuccess.Before(*u.LastCheck):
		line += fmt.Sprintf("; the last check, %s, failed", u.LastCheck.UTC().Format("2 Jan 15:04"))
	case !full && u.Staged != "":
		line += "; " + u.Staged + " is staged for the window"
	case u.Newest != "" && (full || u.Newest != u.Running):
		line += fmt.Sprintf("; %s names %s, checked %s", u.Channel, u.Newest, u.LastCheck.UTC().Format("2 Jan 15:04"))
	case !full:
		line += fmt.Sprintf("; up to date, checked %s", u.LastCheck.UTC().Format("2 Jan 15:04"))
	}
	if full && u.Staged != "" {
		line += "; " + u.Staged + " is staged for the window"
	}
	if u.Failed != "" {
		line += "; fell back from " + u.Failed
	}
	return line
}

// trustLines describes what a node trusts and which key it is, a line each.
func trustLines(trust nodeclient.Trust) []string {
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

// handshakeLine describes the failed handshakes on port for ghost status.
func handshakeLine(port string, failed nodeclient.FailedHandshakes) string {
	name := "HTTPS"
	if port == "deploy" {
		name = "the deploy API"
	}
	return fmt.Sprintf("%d failed client handshakes on %s since boot, the last at %s from %s",
		failed.Failed, name, failed.LastAt.Format(time.RFC3339), terminal.Clean(failed.Last))
}

// otherReleases returns the releases the host keeps that are not running,
// selected or previous.
func otherReleases(status nodeclient.Status) []string {
	var others []string
	for _, id := range status.Releases {
		if id != status.Current && id != status.Selected && id != status.Previous {
			others = append(others, id)
		}
	}
	return others
}

// localPlace says where the local build is on the host.
func localPlace(local string, status nodeclient.Status) string {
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
func diskUsed(disk nodeclient.DiskSpace) string {
	parts := make([]string, 0, len(disk.Used))
	for _, part := range disk.Used {
		parts = append(parts, part.Name+" "+mebibytes(part.Bytes))
	}
	return strings.Join(parts, ", ")
}
