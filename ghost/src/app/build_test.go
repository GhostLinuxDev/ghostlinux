package app

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
)

// testExecutable returns the header of an x86-64 Linux executable, with a
// loader when dynamic is true, followed by tag so that each differs.
func testExecutable(t *testing.T, dynamic bool, tag string) []byte {
	t.Helper()
	header := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Ehsize: 64, Phentsize: 56, Shentsize: 64,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var progs []elf.Prog64
	if dynamic {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 64 + 56, Filesz: 1, Memsz: 1})
		header.Phoff, header.Phnum = 64, 1
	}
	var out bytes.Buffer
	err := binary.Write(&out, binary.LittleEndian, header)
	if err != nil {
		t.Fatal(err)
	}
	for _, prog := range progs {
		err = binary.Write(&out, binary.LittleEndian, prog)
		if err != nil {
			t.Fatal(err)
		}
	}
	out.WriteString(tag)
	return out.Bytes()
}

func TestCheckExecutable(t *testing.T) {
	dir := t.TempDir()
	arm := testExecutable(t, false, "arm")
	binary.LittleEndian.PutUint16(arm[18:], uint16(elf.EM_AARCH64))
	for name, test := range map[string]struct {
		data []byte
		want string
	}{
		"static":       {testExecutable(t, false, "static"), ""},
		"dynamic":      {testExecutable(t, true, "dynamic"), "linked dynamically"},
		"another arch": {arm, "not x86-64"},
		"not ELF":      {[]byte("#!/bin/sh\n"), "not a Linux executable"},
	} {
		path := filepath.Join(dir, name)
		err := os.WriteFile(path, test.data, 0755)
		if err != nil {
			t.Fatal(err)
		}
		err = checkExecutable(path)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: %v; want %q", name, err, test.want)
		}
	}
}

func TestBuildRunsMake(t *testing.T) {
	app := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		err := os.WriteFile(filepath.Join(app, name), data, 0644)
		if err != nil {
			t.Fatal(err)
		}
	}
	appConfig := config.App{Name: "demo"}
	// Outside Git, a build has no revision and is never counted as changed.
	write("static.elf", testExecutable(t, false, "one"))
	write(makefileName, []byte("ghost-build:\n\tmkdir -p bin\n\tcp static.elf bin/app\n"))
	manifest, err := buildApp(app, appConfig, true, false)
	if err != nil || manifest.VCSRevision != "" || manifest.VCSDirty || manifest.Size == 0 || manifest.GoVersion != "" {
		t.Fatalf("build: %+v, %v", manifest, err)
	}
	built, err := os.ReadFile(filepath.Join(app, "bin", "app"))
	if err != nil || !bytes.HasSuffix(built, []byte("one")) {
		t.Fatalf("bin/app: %v", err)
	}

	// A build that writes nothing fails, and does not sign the old one.
	write(makefileName, []byte("ghost-build:\n\ttrue\n"))
	_, err = buildApp(app, appConfig, true, false)
	if err == nil || !strings.Contains(err.Error(), "wrote no bin/app") {
		t.Fatalf("a build that wrote nothing: %v", err)
	}
	write("dynamic.elf", testExecutable(t, true, "two"))
	write(makefileName, []byte("ghost-build:\n\tmkdir -p bin\n\tcp dynamic.elf bin/app\n"))
	_, err = buildApp(app, appConfig, true, false)
	if err == nil || !strings.Contains(err.Error(), "linked dynamically") {
		t.Fatalf("a dynamic executable: %v", err)
	}
	write(makefileName, []byte("other:\n\ttrue\n"))
	_, err = buildApp(app, appConfig, true, false)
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
	write("app/app.elf", testExecutable(t, false, "app"))
	write("notes.txt", []byte("one\n"))
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "start")

	appConfig := config.App{Name: "demo"}
	check := func(step string, want bool) {
		t.Helper()
		manifest, err := buildApp(app, appConfig, true, false)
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
	write("app/app.elf", testExecutable(t, false, "changed"))
	check("modified file in the app", true)
	git("add", "app/app.elf")
	check("staged file in the app", true)
}
