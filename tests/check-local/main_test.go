package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

func TestMain(m *testing.M) {
	testenv.Main(m)
}

func TestLocalEnv(t *testing.T) {
	parent := []string{
		"PATH=/bin", "XDG_CONFIG_HOME=/operator", "GHOST_PASSPHRASE=personal",
		"GHOST_ROOT_PASSPHRASE=personal", "GHOST_NEW_ROOT_PASSPHRASE=personal",
		"MAKEFLAGS=NODE_LIST=/operator/list", "MAKEOVERRIDES=images", "GOWORK=/other/go.work",
	}
	before := slices.Clone(parent)
	got := localEnv(parent, "/check/config")
	want := []string{"PATH=/bin", "XDG_CONFIG_HOME=/check/config", "GOWORK=off"}
	if !slices.Equal(got, want) || !slices.Equal(parent, before) {
		t.Fatalf("local environment %q, parent %q", got, parent)
	}
}

func initRepo(t *testing.T) (git func(...string), write func(string, string)) {
	t.Helper()
	t.Chdir(t.TempDir())
	git = func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write = func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	return git, write
}

func TestCopyInputs(t *testing.T) {
	git, write := initRepo(t)
	write(".gitignore", "ignored.go\n")
	write("gohost/init/main.go", "index")
	write("ghost/deleted.go", "old")
	git("add", "gohost/init/main.go", "ghost/deleted.go")
	if err := os.Remove("ghost/deleted.go"); err != nil {
		t.Fatal(err)
	}

	inputs := []string{
		"Makefile", "src/build/Dockerfile", "gohost/init/main.go", "src/lib/new.go", "apps/canary/Makefile",
		"tests/check-deploy/main.go", "tests/internal/fixture/files.go", "tests/qemu/images.sh",
		"tests/check-deploy/testdata/echoer/main.go", "tests/check-deploy/testdata/sleeper/main.go",
	}
	excluded := []string{"src/lib/ignored.go", "tests/README.md", "apps/canary/ghost.json", "output/node.img", "images/test.img"}
	for _, path := range append(inputs, excluded...) {
		write(path, "working copy")
	}
	for _, cached := range []bool{false, true} {
		if cached {
			for _, name := range []string{"bzImage", "kernel.hash", "gen_init_cpio"} {
				write(filepath.Join("output", name), "cache")
			}
		}
		dir := t.TempDir()
		if err := copyInputs(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
		for _, path := range inputs {
			data, err := os.ReadFile(filepath.Join(dir, path))
			if err != nil || string(data) != "working copy" {
				t.Fatalf("input %s: %q, %v", path, data, err)
			}
		}
		for _, path := range append(excluded, "ghost/deleted.go") {
			if _, err := os.Stat(filepath.Join(dir, path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected input %s: %v", path, err)
			}
		}
		info, err := os.Stat(filepath.Join(dir, "output", "gen_init_cpio"))
		if cached && (err != nil || info.Mode().Perm()&0100 == 0) {
			t.Fatalf("cached tool is not executable: %v", err)
		}
		if !cached && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected cached tool: %v", err)
		}
	}
}
