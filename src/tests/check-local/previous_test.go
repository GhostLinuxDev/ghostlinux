package main

import "testing"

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
