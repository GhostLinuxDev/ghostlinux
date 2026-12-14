package server

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
)

// gitPath is where GoHost puts the git helper, which the app lists in its
// ghost.json. The helper keeps its name there, as git runs its own commands
// by that name.
const gitPath = "/helpers/git"

// git is what the helper said when the app started, which the health check
// reports.
var git struct {
	mu      sync.Mutex
	version string
	err     error
}

// setGit records the helper's version, or why it did not run.
func setGit(version string, err error) {
	git.mu.Lock()
	defer git.mu.Unlock()
	git.version, git.err = version, err
}

// gitState returns the helper's version, or why it did not run.
func gitState() (string, error) {
	git.mu.Lock()
	defer git.mu.Unlock()
	return git.version, git.err
}

// gitVersion runs the helper at path with an empty environment and returns
// the version it prints, such as "git version 2.56.1".
func gitVersion(ctx context.Context, path string) (string, error) {
	cmd := exec.CommandContext(ctx, path, "version")
	// Nothing of the app's own environment reaches git.
	cmd.Env = []string{}
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	version, _, _ := strings.Cut(string(output), "\n")
	if !strings.HasPrefix(version, "git version ") {
		return "", errors.New("the helper did not print a git version")
	}
	return version, nil
}
