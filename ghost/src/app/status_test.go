package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalBuild(t *testing.T) {
	dir := t.TempDir()
	local, err := localBuild(dir)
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
	local, err = localBuild(dir)
	if err != nil {
		t.Fatal(err)
	}
	if local != "abc" {
		t.Fatalf("got %q, want abc", local)
	}
}

func TestLocalPlace(t *testing.T) {
	status := deployStatus{Current: "a", Selected: "b", Previous: "c"}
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
	status := deployStatus{Current: "a", Selected: "b", Previous: "c", Releases: []string{"a", "b", "c", "d"}}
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
	var disk diskSpace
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
	got := handshakeLine("https", failedHandshakes{Failed: 37, Last: "192.0.2.4:51234: EOF\x1b[2J", LastAt: at})
	want := "37 failed client handshakes on HTTPS since boot, the last at 2026-12-07T23:40:00Z from 192.0.2.4:51234: EOF"
	if !strings.HasPrefix(got, want) || strings.Contains(got, "\x1b") {
		t.Fatalf("got %q", got)
	}
	if got := handshakeLine("deploy", failedHandshakes{Failed: 1, LastAt: at}); !strings.Contains(got, "on the deploy API") {
		t.Fatalf("got %q", got)
	}
}

func TestUpdatesLine(t *testing.T) {
	checked := time.Date(2026, 12, 9, 2, 10, 0, 0, time.UTC)
	earlier := checked.Add(-24 * time.Hour)
	for _, test := range []struct {
		updates nodeUpdates
		want    string
	}{
		{nodeUpdates{Channel: "none", Window: "tue 01:30"}, "files from no release; automatic upgrades are off"},
		{nodeUpdates{Channel: "stable", Window: "tue 01:30"}, "files from no release; follows stable, window tue 01:30 UTC; not checked yet"},
		{nodeUpdates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", Staged: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"release 2026.12.2; follows stable, window tue 01:30 UTC; stable names 2026.12.3, checked 9 Dec 02:10; 2026.12.3 is staged for the window"},
		{nodeUpdates{Channel: "testing", Window: "wed 03:00", Running: "2026.12.2", Failed: "2026.12.3", LastCheck: &checked, LastSuccess: &earlier},
			"release 2026.12.2; follows testing, window wed 03:00 UTC; the last check, 9 Dec 02:10, failed; fell back from 2026.12.3"},
	} {
		got := updatesLine(test.updates)
		if got != test.want {
			t.Errorf("got  %s\nwant %s", got, test.want)
		}
	}
}
