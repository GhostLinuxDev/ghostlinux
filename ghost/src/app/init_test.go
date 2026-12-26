package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
)

func TestInit(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	nested := filepath.Join(app, "src", "server")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	log := &outputlog.Log{}
	err := runInit(log, []string{"init"}, app, false, true)
	log.Stop()
	if err != nil || !config.Exists(filepath.Join(app, makefileName)) {
		t.Fatalf("init: %v", err)
	}
	err = runInit(log, []string{"init"}, app, false, true)
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("a second init: %v", err)
	}
	dir, appConfig, err := config.Find(nested)
	if err != nil || dir != app || appConfig.Name != "app" {
		t.Errorf("config.Find = %q, %+v, %v; want %q", dir, appConfig, err, app)
	}
	if info, err := os.Stat(filepath.Join(app, "secrets", "ghost.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("ghost.json: %v, %v", info, err)
	}
}

// ghost init keeps a log once it has made the folder an app's, and none in a
// folder it refuses.
func TestInitKeepsLog(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var log outputlog.Log
	err := run([]string{"init"}, &log)
	log.Stop()
	testutil.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(dir, "build", "log", "ghost-init.log"))
	testutil.NoError(t, err)
	if !strings.Contains(string(data), "Created "+config.FileName) {
		t.Errorf("the log is %q", data)
	}

	err = run([]string{"init"}, &log)
	log.Stop()
	if err == nil {
		t.Fatal("ghost init ran twice in one folder")
	}
	data, err = os.ReadFile(filepath.Join(dir, "build", "log", "ghost-init.log"))
	if err != nil || !strings.Contains(string(data), "Created "+config.FileName) {
		t.Errorf("a failed ghost init replaced the log: %q, %v", data, err)
	}
}
