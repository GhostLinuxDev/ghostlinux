package main

import (
	"slices"
	"testing"
)

func TestPreviousInputs(t *testing.T) {
	git, write := initRepo(t)
	write("src/build/grub.cfg", "")
	write("src/tests/qemu/images.sh", "")
	git("add", "src")
	git("commit", "-qm", "Old layout")
	git("mv", "src/tests", "tests")
	git("commit", "-qm", "Move tests")

	for ref, wantTests := range map[string]bool{"HEAD^": false, "HEAD": true} {
		inputs, err := previousInputs(t.Context(), ref)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(inputs, "src") || slices.Contains(inputs, "tests") != wantTests {
			t.Errorf("%s inputs: %v", ref, inputs)
		}
	}
}

func TestChooseRelease(t *testing.T) {
	const tags = "r2026.12.9\nr2026.12.10\nr2026.11.42\nr2026.12.11-rc\n"
	for _, test := range []struct{ requested, want string }{
		{"", "r2026.12.10"},
		{"r2026.12.9", "r2026.12.9"},
		{"r2026.12.8", ""},
		{"r2026.12.11-rc", ""},
		{"main", ""},
	} {
		got, err := chooseRelease(tags, test.requested)
		if got != test.want || (err != nil) != (test.want == "") {
			t.Fatalf("tag %q: got %q, %v; want %q", test.requested, got, err, test.want)
		}
	}
	if _, err := chooseRelease("", ""); err == nil {
		t.Fatal("accepted a checkout without release tags")
	}
}
