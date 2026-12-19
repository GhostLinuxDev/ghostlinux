package release

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	version, err := ParseVersion("2026.04.3")
	if err != nil || version != (Version{2026, 4, 3}) || version.String() != "2026.04.3" || version.Tag() != "r2026.04.3" {
		t.Fatalf("got %v, %v", version, err)
	}
	for _, text := range []string{"", "r2026.04.3", "2026.4.3", "2026.004.3", "26.04.3", "2026.13.1", "2026.00.1", "2026.04.0", "2026.04.03", "2026.04.+3", "2026.04.3.1", "2026.04", "2026.04.-1", " 2026.04.3"} {
		_, err := ParseVersion(text)
		if err == nil {
			t.Errorf("read %q", text)
		}
	}
}

// TestPaddedVersions checks that N has two digits from 2027, and that 2026's
// releases keep their names.
func TestPaddedVersions(t *testing.T) {
	for text, want := range map[string]Version{
		"2026.12.9":   {2026, 12, 9},
		"2026.12.11":  {2026, 12, 11},
		"2027.01.01":  {2027, 1, 1},
		"2027.01.10":  {2027, 1, 10},
		"2027.01.100": {2027, 1, 100},
	} {
		version, err := ParseVersion(text)
		if err != nil || version != want || version.String() != text || version.Tag() != "r"+text {
			t.Errorf("%s: got %v, %v", text, version, err)
		}
	}
	for _, text := range []string{"2026.12.09", "2027.01.1", "2027.01.00", "2027.01.001", "2027.01.010"} {
		_, err := ParseVersion(text)
		if err == nil {
			t.Errorf("read %q", text)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	ordered := []string{"2025.12.9", "2026.01.1", "2026.04.2", "2026.04.10", "2026.10.1", "2027.01.01", "2027.01.10"}
	for i := range ordered {
		for j := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			got := mustVersion(ordered[i]).Compare(mustVersion(ordered[j]))
			if got != want {
				t.Errorf("%s against %s: got %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
}

func TestAllowsGhost(t *testing.T) {
	manifest := testManifest("2026.04.3")
	manifest.Ghost = "v0.4.10"
	for version, allowed := range map[string]bool{"v0.4.10": true, "v0.4.11": true, "v0.5.0": true, "v1.0.0": true, "v0.4.9": false, "v0.3.99": false, "0.4.10": false, "v0.4.10-rc1": false, "(devel)": false} {
		err := manifest.AllowsGhost(version)
		if (err == nil) != allowed {
			t.Errorf("ghost %s: %v", version, err)
		}
	}
}

func TestManifestValidate(t *testing.T) {
	cases := map[string]func(*Manifest){
		"no version":    func(m *Manifest) { m.Version = Version{} },
		"no ghost":      func(m *Manifest) { m.Ghost = "" },
		"bad ghost":     func(m *Manifest) { m.Ghost = "v01.2.3" },
		"no files":      func(m *Manifest) { m.Files = nil },
		"no name":       func(m *Manifest) { m.Files[0].Name = "" },
		"a path":        func(m *Manifest) { m.Files[0].Name = "../bzImage" },
		"dot dot":       func(m *Manifest) { m.Files[0].Name = ".." },
		"twice":         func(m *Manifest) { m.Files[1].Name = m.Files[0].Name },
		"short sha256":  func(m *Manifest) { m.Files[0].SHA256 = m.Files[0].SHA256[1:] },
		"upper sha256":  func(m *Manifest) { m.Files[0].SHA256 = strings.ToUpper(m.Files[0].SHA256) },
		"no size":       func(m *Manifest) { m.Files[0].Size = 0 },
		"negative size": func(m *Manifest) { m.Files[0].Size = -1 },
	}
	valid := testManifest("2026.04.3")
	err := valid.Validate()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range cases {
		manifest := testManifest("2026.04.3")
		change(&manifest)
		if manifest.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
		_, err := SignManifest(manifest, edSigner("a"))
		if err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestManifestCheck(t *testing.T) {
	manifest := testManifest("2026.04.3")
	err := manifest.Check("bzImage", bytes.NewReader(kernel))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"short":   kernel[:len(kernel)-1],
		"long":    append(bytes.Clone(kernel), 'x'),
		"changed": bytes.Replace(kernel, []byte("a"), []byte("b"), 1),
		"other":   gohost,
	}
	for name, data := range cases {
		if manifest.Check("bzImage", bytes.NewReader(data)) == nil {
			t.Errorf("%s: matched", name)
		}
	}
	if manifest.Check("gohost.img", bytes.NewReader(kernel)) == nil {
		t.Error("matched a file the manifest does not name")
	}
}

func TestChannelValidate(t *testing.T) {
	valid := Channel{Channel: Testing, Revision: 1, Version: mustVersion("2026.04.3"), Manifest: HashFile(kernel)}
	err := valid.Validate()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Channel){
		"no channel":    func(c *Channel) { c.Channel = "" },
		"a path":        func(c *Channel) { c.Channel = "../stable" },
		"upper case":    func(c *Channel) { c.Channel = "Stable" },
		"no revision":   func(c *Channel) { c.Revision = 0 },
		"no version":    func(c *Channel) { c.Version = Version{} },
		"no manifest":   func(c *Channel) { c.Manifest = "" },
		"sha256 prefix": func(c *Channel) { c.Manifest = "sha256:" + c.Manifest[7:] },
	}
	for name, change := range cases {
		channel := valid
		change(&channel)
		if channel.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
		_, err := SignChannel(channel, edSigner("a"))
		if err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
