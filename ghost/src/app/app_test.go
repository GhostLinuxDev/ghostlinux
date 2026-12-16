package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
)

// ghost init keeps a log once it has made the folder an app's, and none in a
// folder it refuses.
func TestInitKeepsLog(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var log outputlog.Log
	err := run([]string{"init"}, &log)
	log.Stop()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "build", "log", "ghost-init.log"))
	if err != nil {
		t.Fatal(err)
	}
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
