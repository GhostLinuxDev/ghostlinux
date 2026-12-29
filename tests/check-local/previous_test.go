package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/tests/internal/fixture"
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

func TestPreviousCacheKeepsOnlyKeylessBuild(t *testing.T) {
	git, write := initRepo(t)
	for _, name := range []string{"go.mod", "go.sum", "apps/canary/main.go", "gohost/main.go", "ghost/main.go", "src/build/grub.cfg"} {
		write(name, "fixture")
	}
	write("Makefile", `image:
	test -z "$(NODE_LIST)"
	mkdir -p images gohost/bin
	echo disk > images/gohost-linux-7.4.img
	echo binary > gohost/bin/gohost
	echo temporary > output/bzImage
`)
	git("add", ".")
	git("commit", "-qm", "Fixture")
	work, err := fixture.NewWorkspace("output/log/check-previous.log")
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	r := runner{Workspace: work, env: fixture.IsolatedEnv(os.Environ(), filepath.Join(work.Dir, "config"))}
	old := filepath.Join(work.Dir, "previous")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "cached")
	if err := r.buildPrevious(t.Context(), old, "r2026.12.13", "HEAD", cache); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 2 || entries[0].Name() != "gohost" || entries[1].Name() != "node.img" {
		t.Fatalf("cached files: %v, %v", entries, err)
	}
}
