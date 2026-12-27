package main

import (
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
	"github.com/ghostlinuxdev/ghostlinux/tests/qemu"
)

func TestBuildFixtures(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-compiles the deploy fixtures")
	}
	t.Chdir("../..")
	for name, kind := range map[string]string{serviceName: "service", helperName: "helper"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			f := deployFixture{dir: dir, kind: kind}
			c := checker{deployPort: 12345}
			err := c.prepareFixture(f)
			if err != nil {
				t.Fatal(err)
			}
			err = f.writeMakefile("-s -w -X main.build=fixture-test")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("make", "ghost-build")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("build %s: %v\n%s", name, err, out)
			}
			info, err := buildinfo.ReadFile(filepath.Join(dir, "bin", "app"))
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Base(info.Path) != name {
				t.Fatalf("built %q, want fixture %q", info.Path, name)
			}
		})
	}
}

func TestConfigureUsesOnlyLocalDeployHost(t *testing.T) {
	c := checker{appDir: t.TempDir(), deployPort: 12345, nodeName: "check-node"}
	secrets := filepath.Join(c.appDir, "secrets")
	err := os.Mkdir(secrets, 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = c.configure("", "/missing")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(secrets, "ghost.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Name   string                    `json:"name"`
		Hosts  map[string]map[string]any `json:"hosts"`
		Health map[string]string         `json:"health"`
	}
	err = json.Unmarshal(data, &config)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Hosts) != 1 ||
		config.Hosts[hostName]["address"] != "127.0.0.1:12345" || config.Hosts[hostName]["https"] != qemu.Host {
		t.Fatalf("expected only the loopback deploy host, got %+v", config)
	}
	if config.Name != appName || config.Health["path"] != "/missing" {
		t.Fatalf("expected the check's app and the requested health path, got %+v", config)
	}
	if config.Hosts[hostName]["name"] != "check-node" || config.Hosts[hostName]["debug"] != true {
		t.Fatalf("expected the node's settings, got %+v", config.Hosts[hostName])
	}
}

func TestDamageSelection(t *testing.T) {
	image := filepath.Join(t.TempDir(), "disk.img")
	err := os.WriteFile(image, []byte("before new\nold\n after"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = damageSelection(image, "new", "old")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(image)
	if err != nil || string(data) != "before !ew\nold\n after" {
		t.Fatalf("image: %q, %v", data, err)
	}
	err = damageSelection(image, "new", "old")
	if err == nil {
		t.Fatal("expected an error when the selection is missing")
	}
}

func TestSelectMissingRelease(t *testing.T) {
	for _, test := range []struct{ current, want string }{
		{current: "abc", want: "0bc"},
		{current: "0bc", want: "1bc"},
	} {
		image := filepath.Join(t.TempDir(), "disk.img")
		err := os.WriteFile(image, []byte("before "+test.current+"\nold\n after"), 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = selectMissingRelease(image, test.current, "old")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(image)
		if err != nil || string(data) != "before "+test.want+"\nold\n after" {
			t.Fatalf("image: %q, %v", data, err)
		}
	}
}

// The kernel requires four-byte alignment for newc headers, data and trailer.
func TestInitArchive(t *testing.T) {
	compressed, err := initArchive([]byte("gohost"))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	// 110 bytes of header and "gohost" with its terminator make 117, padded to 120.
	const header = "070701" + "00000000" + "000081ED" + "00000000" + "00000000" + "00000001" + "00000000" +
		"00000006" + "00000000" + "00000000" + "00000000" + "00000000" + "00000007" + "00000000"
	want := header + "gohost\x00\x00\x00\x00" + "gohost\x00\x00"
	if len(archive)%4 != 0 || !strings.HasPrefix(string(archive), want) {
		t.Fatalf("archive starts %q, want %q", archive[:min(len(archive), len(want))], want)
	}
	trailer := string(archive[len(want):])
	if !strings.HasPrefix(trailer, "070701") || !strings.HasSuffix(trailer, "0000000B"+"00000000"+"TRAILER!!!\x00\x00\x00\x00") {
		t.Fatalf("archive ends %q", trailer)
	}
}

func TestExpectConfinedProxy(t *testing.T) {
	console := filepath.Join(t.TempDir(), "console.log")
	for _, test := range []struct {
		console string
		ok      bool
	}{
		{console: "GoHost booted (PID 1)\n"},
		{console: "2026/12/09 00:01:20 " + confinedProxy + "\n", ok: true},
		{console: "2026/12/09 00:01:20 " + confinedProxy + "\r\n2026/12/09 00:01:21 " + confinedProxy + "\n", ok: true},
		{console: "2026/12/09 00:01:20 " + confinedProxy + "\n2026/12/09 00:01:21 Proxy: running as UID 0, GID 0, groups [], no_new_privs 1, in a root of [proxy]\n"},
		{console: "2026/12/09 00:01:20 Proxy: running as UID 65533, GID 65533, groups [], no_new_privs 1, in a root of [init proxy]\n"},
		{console: "2026/12/09 00:01:20 " + confinedProxy + "\n2026/12/09 00:01:21 GoHost proxy: confine the proxy: mount root: no space\n"},
	} {
		err := os.WriteFile(console, []byte(confinedManager+"\n"+test.console), 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = expectConfinedProxy(console)
		if (err == nil) != test.ok {
			t.Errorf("console %q: %v", test.console, err)
		}
	}
}

func TestUpdateWindow(t *testing.T) {
	for _, now := range []time.Time{
		time.Date(2026, 12, 8, 23, 59, 0, 0, time.UTC),
		time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 10, 14, 31, 0, 0, time.FixedZone("ahead", 5*3600)),
	} {
		window, err := settings.ParseWindow(updateWindow(now))
		if err != nil {
			t.Fatal(err)
		}
		if !window.Contains(now) || !window.Contains(now.Add(time.Hour)) {
			t.Errorf("window %s does not hold %s and the hour after", window, now)
		}
	}
}

func TestParseGroups(t *testing.T) {
	tests := []struct {
		text string
		want []string
	}{
		{"", nil},
		{"upgrade", []string{groupUpgrade}},
		{"upgrade, claim", []string{groupUpgrade, groupClaim}},
		{"all", allGroups},
		{"previous", []string{groupPrevious}},
		{"manager", []string{groupManager}},
	}
	for _, test := range tests {
		groups, err := parseGroups(test.text)
		if err != nil {
			t.Fatalf("parseGroups(%q): %v", test.text, err)
		}
		if len(groups) != len(test.want) {
			t.Errorf("parseGroups(%q) = %v, want %v", test.text, groups, test.want)
		}
		for _, name := range test.want {
			if !groups[name] {
				t.Errorf("parseGroups(%q) = %v, want %v", test.text, groups, test.want)
			}
		}
	}
	for _, name := range []string{groupPrevious, groupManager} {
		if _, err := parseGroups(name + ",all"); err == nil {
			t.Errorf("%s must run alone", name)
		}
	}
	_, err := parseGroups("upgrade,extended")
	if err == nil {
		t.Error("parseGroups accepted a group that does not exist")
	}
}
