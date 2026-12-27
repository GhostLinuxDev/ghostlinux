package apprelease

import (
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, name := range []string{"0", "aA0._-", strings.Repeat("z", 64)} {
		if !ValidName(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"", ".a", "-a", "_a", "a/b", "a b", "a\n", "aé", "a\xff", strings.Repeat("z", 65)} {
		if ValidName(name) {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestID(t *testing.T) {
	base := Manifest{Schema: 1, App: "canary", SHA256: "ab", Size: 10}
	id := ID(base)
	if len(id) != 64 || id == base.SHA256 {
		t.Fatalf("ID %q", id)
	}
	// The same manifest has the same ID, as ghost and GoHost each work it out.
	if ID(base) != id {
		t.Fatal("ID changed")
	}
	empty := base
	empty.Helpers = []string{}
	if ID(empty) != id {
		t.Fatal("an empty list of helpers changed the ID")
	}
	for name, changed := range map[string]Manifest{
		"helpers": {Schema: 1, App: "canary", SHA256: "ab", Size: 10, Helpers: []string{"git"}},
		"limits":  {Schema: 1, App: "canary", SHA256: "ab", Size: 10, MaxRequestBytes: 1 << 30},
		"timeout": {Schema: 1, App: "canary", SHA256: "ab", Size: 10, RequestTimeout: "1h"},
		"release": {Schema: 1, App: "canary", SHA256: "ab", Size: 10, MaxReleaseMB: 32},
		"kind":    {Schema: 1, App: "canary", Kind: "service", SHA256: "ab", Size: 10},
		"app":     {Schema: 1, App: "web", SHA256: "ab", Size: 10},
		"binary":  {Schema: 1, App: "canary", SHA256: "cd", Size: 10},
		"size":    {Schema: 1, App: "canary", SHA256: "ab", Size: 11},
	} {
		if ID(changed) == id {
			t.Errorf("a change of %s kept the ID", name)
		}
	}
	// Changing this value would rename every stored release.
	const want = "de0a4669ec3d8c31f03315b33fb2c49cb75136f08e9091f326778175b1e5d597"
	if id != want {
		t.Errorf("ID %s, want %s", id, want)
	}
}
