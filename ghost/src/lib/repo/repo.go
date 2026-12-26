// Package repo reads the Git repository and Go module ghost runs in.
package repo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Ghost identifies apps deployed from main without release tags.
const Ghost = "github.com/ghostlinuxdev/ghostlinux"

// Module returns the module declared in dir or "" if absent.
func Module(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		module, ok := strings.CutPrefix(strings.TrimSpace(line), "module ")
		if ok {
			return strings.Trim(strings.TrimSpace(module), `"`)
		}
	}
	return ""
}

// Git runs git with args in dir, and returns its output.
func Git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}
