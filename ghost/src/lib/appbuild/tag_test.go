package appbuild

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
)

func TestTagRelease(t *testing.T) {
	// Keep the user's Git settings out of the test repository.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(name, "test")
	}
	for _, name := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(name, "test@example.com")
	}
	root := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	commit := func(content string) string {
		t.Helper()
		testutil.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte(content), 0644))
		git("add", ".")
		git("commit", "-qm", content)
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "-b", "main")
	first := commit("one")
	second := commit("two")
	git("checkout", "-q", "-b", "branch")
	side := commit("three")

	check := func(step, app, revision, want string, wantCreated bool) {
		t.Helper()
		tag, created, err := Tag(root, Manifest{Manifest: apprelease.Manifest{App: app, SHA256: "abc"}, VCSRevision: revision})
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if tag != want || created != wantCreated {
			t.Fatalf("%s: tag %q, created %t; want %q, %t", step, tag, created, want, wantCreated)
		}
	}
	check("first release", "demo", first, "demo_r1", true)
	check("same release on another host", "demo", first, "demo_r1", false)
	check("another app at the same commit", "other", first, "other_r1", true)
	// Tags that are not release numbers are passed over.
	git("tag", "demo_r9x", second)
	git("tag", "demo_r07", second)
	git("tag", "demo_r11", first)
	check("next release", "demo", second, "demo_r12", true)
	check("next release again", "demo", second, "demo_r12", false)

	_, _, err := Tag(root, Manifest{Manifest: apprelease.Manifest{App: "demo"}, VCSRevision: side})
	if err == nil {
		t.Fatal("tagged a commit that is not on main")
	}
	_, _, err = Tag(root, Manifest{Manifest: apprelease.Manifest{App: "demo"}, VCSRevision: second, VCSDirty: true})
	if err == nil {
		t.Fatal("tagged a release built with uncommitted changes")
	}
	message := git("tag", "--list", "--format=%(contents:subject)", "demo_r12")
	if message != "demo release "+(Manifest{Manifest: apprelease.Manifest{App: "demo", SHA256: "abc"}}).ID() {
		t.Fatalf("tag message %q", message)
	}

	// A copy of the app in an ignored folder, as the checks make, is not
	// the code at that commit.
	git("checkout", "-q", "main")
	testutil.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte("/copy\n"), 0644))
	git("add", ".gitignore")
	git("commit", "-qm", "ignore")
	copied := filepath.Join(root, "copy")
	testutil.NoError(t, os.Mkdir(copied, 0755))
	testutil.NoError(t, os.WriteFile(filepath.Join(copied, "main.go"), []byte("package main\n"), 0644))
	_, _, err = Tag(copied, Manifest{Manifest: apprelease.Manifest{App: "copy"}, VCSRevision: git("rev-parse", "HEAD")})
	if err == nil {
		t.Fatal("tagged a release built from an untracked folder")
	}

	// ghost's own repository, whose canary app is deployed only to test,
	// tags no releases.
	testutil.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module "+repo.Ghost+"\n\ngo 1.27.0\n"), 0644))
	git("add", "go.mod")
	git("commit", "-qm", "ghost")
	tag, created, err := Tag(root, Manifest{Manifest: apprelease.Manifest{App: "app"}, VCSRevision: git("rev-parse", "HEAD")})
	if err != nil || tag != "" || created {
		t.Fatalf("ghost's repository: tag %q, created %t, error %v", tag, created, err)
	}
	if tags := git("tag", "--list", "app_r*"); tags != "" {
		t.Fatalf("ghost's repository has tags %q", tags)
	}
}

func TestOnThisMachine(t *testing.T) {
	app := config.App{Hosts: map[string]config.Host{
		"qemu":      {Address: "127.0.0.1:44678"},
		"qemu-ipv6": {Address: "[::1]:44678"},
		"name":      {Address: "localhost:44678"},
		"droplet":   {Address: "203.0.113.5:44678"},
		"dns":       {Address: "node.example.com:44678"},
	}}
	for _, test := range []struct {
		names []string
		want  bool
	}{
		{[]string{"qemu"}, true},
		{[]string{"qemu", "qemu-ipv6", "name"}, true},
		{[]string{"droplet"}, false},
		{[]string{"qemu", "droplet"}, false},
		{[]string{"dns"}, false},
	} {
		got := OnThisMachine(app, test.names)
		if got != test.want {
			t.Errorf("OnThisMachine(%v) = %t, want %t", test.names, got, test.want)
		}
	}
}
