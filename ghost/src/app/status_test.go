package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

func TestLocalBuild(t *testing.T) {
	dir := t.TempDir()
	local, err := localBuild(dir, nodeclient.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if local != "" {
		t.Fatalf("no manifest gave %q", local)
	}
	err = os.MkdirAll(filepath.Join(dir, "bin"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, "bin", "manifest.json"), []byte(`{"sha256":"abc"}`), 0644)
	if err != nil {
		t.Fatal(err)
	}
	local, err = localBuild(dir, nodeclient.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if local != "abc" {
		t.Fatalf("got %q, want abc", local)
	}
}

func TestLocalPlace(t *testing.T) {
	status := nodeclient.Status{Current: "a", Selected: "b", Previous: "c"}
	for local, want := range map[string]string{
		"a": "running",
		"b": "selected",
		"c": "previous",
		"d": "not on this host",
	} {
		got := localPlace(local, status)
		if got != want {
			t.Errorf("localPlace(%q) = %q, want %q", local, got, want)
		}
	}
}

func TestOtherReleases(t *testing.T) {
	status := nodeclient.Status{Current: "a", Selected: "b", Previous: "c", Releases: []string{"a", "b", "c", "d"}}
	got := otherReleases(status)
	if len(got) != 1 || got[0] != "d" {
		t.Fatalf("otherReleases = %q, want [d]", got)
	}
	status.Releases = []string{"a", "c"}
	got = otherReleases(status)
	if len(got) != 0 {
		t.Fatalf("otherReleases = %q, want none", got)
	}
}

func TestMebibytes(t *testing.T) {
	for size, want := range map[int64]string{0: "0.0 MiB", 3856105: "3.7 MiB", 63 << 20: "63.0 MiB"} {
		got := mebibytes(size)
		if got != want {
			t.Errorf("mebibytes(%d) = %q, want %q", size, got, want)
		}
	}
}

func TestDiskUsed(t *testing.T) {
	var disk nodeclient.DiskSpace
	err := json.Unmarshal([]byte(`{"size":59113472,"free":2097152,"used":[{"name":"releases","bytes":30670848},{"name":"services","bytes":15335424},{"name":"boot","bytes":6606028}]}`), &disk)
	if err != nil {
		t.Fatal(err)
	}
	got := diskUsed(disk)
	want := "releases 29.2 MiB, services 14.6 MiB, boot 6.3 MiB"
	if got != want {
		t.Errorf("diskUsed = %q, want %q", got, want)
	}
}

func TestHandshakeLine(t *testing.T) {
	at := time.Date(2026, 12, 7, 23, 40, 0, 0, time.UTC)
	got := handshakeLine("https", nodeclient.FailedHandshakes{Failed: 37, Last: "192.0.2.4:51234: EOF\x1b[2J", LastAt: at})
	want := "37 failed client handshakes on HTTPS since boot, the last at 2026-12-07T23:40:00Z from 192.0.2.4:51234: EOF"
	if !strings.HasPrefix(got, want) || strings.Contains(got, "\x1b") {
		t.Fatalf("got %q", got)
	}
	if got := handshakeLine("deploy", nodeclient.FailedHandshakes{Failed: 1, LastAt: at}); !strings.Contains(got, "on the deploy API") {
		t.Fatalf("got %q", got)
	}
}

func TestUpdatesLine(t *testing.T) {
	checked := time.Date(2026, 12, 9, 2, 10, 0, 0, time.UTC)
	earlier := checked.Add(-24 * time.Hour)
	for _, test := range []struct {
		updates nodeclient.Updates
		want    string
	}{
		{nodeclient.Updates{Channel: "none", Window: "tue 01:30"}, "files from no release; automatic upgrades are off"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30"}, "files from no release; follows stable, window tue 01:30 UTC; not checked yet"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", Staged: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"release 2026.12.2; follows stable, window tue 01:30 UTC; stable names 2026.12.3, checked 9 Dec 02:10; 2026.12.3 is staged for the window"},
		{nodeclient.Updates{Channel: "testing", Window: "wed 03:00", Running: "2026.12.2", Failed: "2026.12.3", LastCheck: &checked, LastSuccess: &earlier},
			"release 2026.12.2; follows testing, window wed 03:00 UTC; the last check, 9 Dec 02:10, failed; fell back from 2026.12.3"},
	} {
		got := updatesLine(test.updates)
		if got != test.want {
			t.Errorf("got  %s\nwant %s", got, test.want)
		}
	}
}

func TestUpdatesShort(t *testing.T) {
	checked := time.Date(2026, 12, 9, 2, 10, 0, 0, time.UTC)
	earlier := checked.Add(-24 * time.Hour)
	for _, test := range []struct {
		updates nodeclient.Updates
		want    string
	}{
		{nodeclient.Updates{Channel: "none", Window: "tue 01:30"}, "automatic upgrades are off"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30"}, "follows stable, window tue 01:30 UTC; not checked yet"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", Staged: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; 2026.12.3 is staged for the window"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; stable names 2026.12.3, checked 9 Dec 02:10"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.3", Newest: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; up to date, checked 9 Dec 02:10"},
		{nodeclient.Updates{Channel: "testing", Window: "wed 03:00", Running: "2026.12.2", Failed: "2026.12.3", LastCheck: &checked, LastSuccess: &earlier},
			"follows testing, window wed 03:00 UTC; the last check, 9 Dec 02:10, failed; fell back from 2026.12.3"},
	} {
		got := updatesShort(test.updates)
		if got != test.want {
			t.Errorf("got  %s\nwant %s", got, test.want)
		}
	}
}

// statusFixture is a healthy node running the local build, as ghost status
// sees it.
func statusFixture() statusView {
	checked := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	var restarts uint64
	status := nodeclient.Status{App: "web", Current: strings.Repeat("a", 64), Previous: strings.Repeat("b", 64), Restarts: &restarts,
		GoHost: strings.Repeat("c", 64), Kernel: strings.Repeat("d", 64), KernelRelease: "7.3.8",
		Updates: &nodeclient.Updates{Channel: "stable", Window: "sat 03:00", Running: "2026.12.5", Newest: "2026.12.6", Staged: "2026.12.6", LastCheck: &checked, LastSuccess: &checked},
		Disk:    &nodeclient.DiskSpace{Size: 100 << 20, Free: 90 << 20}}
	status.Activation.State = "active"
	status.Activation.HealthPath = "/health"
	return statusView{host: "production", address: "203.0.113.10:44678", status: status, local: strings.Repeat("a", 64), now: checked}
}

// A healthy node's status is the app's state and releases, the system and
// the disk, with releases by their first 12 characters.
func TestPrintStatus(t *testing.T) {
	var out strings.Builder
	printStatus(&out, statusFixture())
	want := `web on production (203.0.113.10:44678)
  State:     active
  Running:   aaaaaaaaaaaa (local build)
  Previous:  bbbbbbbbbbbb
  System:    release 2026.12.5, Linux 7.3.8
  Updates:   follows stable, window sat 03:00 UTC; 2026.12.6 is staged for the window
  Disk:      90.0 MiB free of 100.0 MiB
`
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// What is wrong shows without -v: a startup error, restarts, an activation
// error, a selected release that is not running and a local build that is
// not deployed.
func TestPrintStatusShowsProblems(t *testing.T) {
	view := statusFixture()
	restarts := uint64(3)
	view.status.Restarts = &restarts
	view.status.StartupError = "the release did not start"
	view.status.Activation.Error = "health check failed"
	view.status.Selected = strings.Repeat("e", 64)
	view.local = strings.Repeat("f", 64)
	var out strings.Builder
	printStatus(&out, view)
	for _, line := range []string{
		"  Startup:   the release did not start\n",
		"  State:     active, 3 restarts since activation or boot\n",
		"  Detail:    health check failed\n",
		"  Running:   aaaaaaaaaaaa\n",
		"  Selected:  eeeeeeeeeeee\n",
		"  Local:     ffffffffffff (not on this host)\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("the status lacks %q:\n%s", line, out.String())
		}
	}
}

// A volume shows under the disk by its name, with its free space and size
// once the node has mounted it, and no line shows when there is none.
func TestPrintStatusVolume(t *testing.T) {
	tests := []struct {
		volume *nodeclient.Volume
		want   string
	}{
		{nil, ""},
		{&nodeclient.Volume{Name: "volume-ghost"}, "  Volume:    volume-ghost\n"},
		{&nodeclient.Volume{Name: "volume-ghost", Size: 200 << 20, Free: 150 << 20}, "  Volume:    volume-ghost, 150.0 MiB free of 200.0 MiB\n"},
	}
	for _, test := range tests {
		view := statusFixture()
		view.status.Volume = test.volume
		var out strings.Builder
		printStatus(&out, view)
		disk := "  Disk:      90.0 MiB free of 100.0 MiB\n"
		if !strings.Contains(out.String(), disk+test.want) {
			t.Errorf("volume %+v: got\n%s\nwant %q under the disk", test.volume, out.String(), test.want)
		}
		if test.volume == nil && strings.Contains(out.String(), "Volume:") {
			t.Errorf("no volume: got a volume line\n%s", out.String())
		}
	}
}

// ghost status -v keeps every line, with full release IDs.
func TestPrintFullStatus(t *testing.T) {
	var out strings.Builder
	printFullStatus(&out, statusFixture())
	for _, line := range []string{
		"  Running:   " + strings.Repeat("a", 64) + "\n",
		"  Restarts:  0 since activation or boot\n",
		"  Health:    /health\n",
		"  GoHost:    " + strings.Repeat("c", 64) + "\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("the full status lacks %q:\n%s", line, out.String())
		}
	}
}
