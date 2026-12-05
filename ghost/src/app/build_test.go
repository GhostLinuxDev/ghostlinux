package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOnlyAppFolderMakesBuildDirty(t *testing.T) {
	// Keep the user's Git settings out of the test repository.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	app := filepath.Join(root, "app")
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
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
	write(".gitignore", "/app/secrets/\n")
	write("go.mod", "module demo\n\ngo 1.26\n")
	write("app/main.go", "package main\n\nfunc main() {}\n")
	write("notes.txt", "one\n")
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "start")

	config := appConfig{Name: "demo", Build: buildConfig{Package: "."}}
	check := func(step string, want bool) {
		t.Helper()
		manifest, err := buildApp(app, config, true, false)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if manifest.VCSDirty != want || manifest.VCSRevision == "" {
			t.Fatalf("%s: dirty %t, revision %q; want dirty %t", step, manifest.VCSDirty, manifest.VCSRevision, want)
		}
	}
	check("clean", false)
	write("app/secrets/ghost.json", "{}\n")
	check("ignored file in the app", false)
	write("notes.txt", "two\n")
	write("other/new.txt", "new\n")
	check("changes outside the app", false)
	write("app/new.txt", "new\n")
	check("untracked file in the app", true)
	if err := os.Remove(filepath.Join(app, "new.txt")); err != nil {
		t.Fatal(err)
	}
	write("app/main.go", "package main\n\nfunc main() { println() }\n")
	check("modified file in the app", true)
	git("add", "app/main.go")
	check("staged file in the app", true)
}
