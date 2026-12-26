package appbuild

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

func TestCheckExecutable(t *testing.T) {
	dir := t.TempDir()
	arm := testutil.Executable(t, false, "arm")
	binary.LittleEndian.PutUint16(arm[18:], uint16(elf.EM_AARCH64))
	for name, test := range map[string]struct {
		data []byte
		want string
	}{
		"static":       {testutil.Executable(t, false, "static"), ""},
		"dynamic":      {testutil.Executable(t, true, "dynamic"), "linked dynamically"},
		"another arch": {arm, "not x86-64"},
		"not ELF":      {[]byte("#!/bin/sh\n"), "not a Linux executable"},
	} {
		path := filepath.Join(dir, name)
		testutil.NoError(t, os.WriteFile(path, test.data, 0755))
		err := checkExecutable(path)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: %v; want %q", name, err, test.want)
		}
	}
}

func TestBuildRunsMake(t *testing.T) {
	app := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		testutil.NoError(t, os.WriteFile(filepath.Join(app, name), data, 0644))
	}
	appConfig := config.App{Name: "demo"}
	// Outside Git, a build has no revision and is never counted as changed.
	write("static.elf", testutil.Executable(t, false, "one"))
	write("Makefile", []byte("ghost-build:\n\tmkdir -p bin\n\tcp static.elf bin/app\n"))
	manifest, err := Build(app, appConfig, true, false)
	if err != nil || manifest.VCSRevision != "" || manifest.VCSDirty || manifest.Size == 0 || manifest.GoVersion != "" {
		t.Fatalf("build: %+v, %v", manifest, err)
	}
	built, err := os.ReadFile(filepath.Join(app, "bin", "app"))
	if err != nil || !bytes.HasSuffix(built, []byte("one")) {
		t.Fatalf("bin/app: %v", err)
	}

	// A build that writes nothing fails, and does not sign the old one.
	write("Makefile", []byte("ghost-build:\n\ttrue\n"))
	_, err = Build(app, appConfig, true, false)
	if err == nil || !strings.Contains(err.Error(), "wrote no bin/app") {
		t.Fatalf("a build that wrote nothing: %v", err)
	}
	write("dynamic.elf", testutil.Executable(t, true, "two"))
	write("Makefile", []byte("ghost-build:\n\tmkdir -p bin\n\tcp dynamic.elf bin/app\n"))
	_, err = Build(app, appConfig, true, false)
	if err == nil || !strings.Contains(err.Error(), "linked dynamically") {
		t.Fatalf("a dynamic executable: %v", err)
	}
	write("Makefile", []byte("other:\n\ttrue\n"))
	_, err = Build(app, appConfig, true, false)
	if err == nil || !strings.Contains(err.Error(), "make ghost-build") {
		t.Fatalf("a Makefile with no ghost-build: %v", err)
	}
}

func TestOnlyAppFolderMakesBuildDirty(t *testing.T) {
	// Keep the user's Git settings out of the test repository.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	app := filepath.Join(root, "app")
	write := func(name string, content []byte) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.com"}, args...)...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	// bin/ is deliberately not ignored: ghost's own output must not count.
	write(".gitignore", []byte("/app/secrets/\n"))
	write("app/Makefile", []byte("ghost-build:\n\tmkdir -p bin\n\tcp app.elf bin/app\n"))
	write("app/app.elf", testutil.Executable(t, false, "app"))
	write("notes.txt", []byte("one\n"))
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "start")

	appConfig := config.App{Name: "demo"}
	check := func(step string, want bool) {
		t.Helper()
		manifest, err := Build(app, appConfig, true, false)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if manifest.VCSDirty != want || manifest.VCSRevision == "" {
			t.Fatalf("%s: dirty %t, revision %q; want dirty %t", step, manifest.VCSDirty, manifest.VCSRevision, want)
		}
	}
	check("clean", false)
	write("app/secrets/ghost.json", []byte("{}\n"))
	check("ignored file in the app", false)
	write("notes.txt", []byte("two\n"))
	write("other/new.txt", []byte("new\n"))
	check("changes outside the app", false)
	write("app/new.txt", []byte("new\n"))
	check("untracked file in the app", true)
	if err := os.Remove(filepath.Join(app, "new.txt")); err != nil {
		t.Fatal(err)
	}
	write("app/app.elf", testutil.Executable(t, false, "changed"))
	check("modified file in the app", true)
	git("add", "app/app.elf")
	check("staged file in the app", true)
}

// A signed manifest has a flat JSON format shared with existing nodes.
func TestManifestWireFormat(t *testing.T) {
	const wire = `{"schema":1,"app":"demo","helpers":["tool"],"max_request_bytes":42,"request_timeout":"2m","max_release_mb":80,"sha256":"abc","size":12,"go_version":"go1.27","vcs_revision":"def","vcs_dirty":true,"built_at":"2026-01-01T00:00:00Z"}`
	var built Manifest
	var node apprelease.Manifest
	testutil.NoError(t, json.Unmarshal([]byte(wire), &built))
	testutil.NoError(t, json.Unmarshal([]byte(wire), &node))
	got, err := json.Marshal(built)
	testutil.NoError(t, err)
	if string(got) != wire || built.ID() != apprelease.ID(node) {
		t.Fatalf("unexpected manifest %s or release ID %s", got, built.ID())
	}
}
