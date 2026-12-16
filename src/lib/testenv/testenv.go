// Package testenv keeps tests away from the operator's own setup: their
// ghost secrets folder, the passphrases in their environment, their git and
// GitHub configuration and sign-in, and any network outside this machine.
package testenv

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Unreachable is a proxy no one listens on: HTTP to any host but this
// machine fails at once, rather than reaching it.
const Unreachable = "http://127.0.0.1:9"

// gitConfig names who commits in tests, and the branch a new repository
// starts on, in place of the operator's own git configuration.
const gitConfig = "[user]\n\tname = Ghost Test\n\temail = test@example.com\n[init]\n\tdefaultBranch = main\n"

// cleared are variables a test must never take from the operator: ghost's
// passphrases, and tokens that sign gh or git in.
var cleared = []string{
	"GHOST_PASSPHRASE", "GHOST_ROOT_PASSPHRASE", "GHOST_NEW_ROOT_PASSPHRASE",
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN",
}

// Main runs the tests, as TestMain does, once Isolate has set the process
// apart, and exits with their result.
func Main(m *testing.M) {
	folder, err := Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testenv:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(folder)
	os.Exit(code)
}

// Isolate gives the process a new, empty config folder, so that ghost's
// secrets folder and gh's sign-in are its own, a git configuration of its
// own, clears the operator's passphrases and tokens, and sends HTTP through
// a proxy that refuses it. It returns the folder for the caller to remove.
func Isolate() (string, error) {
	folder, err := os.MkdirTemp("", "ghost-test-")
	if err != nil {
		return "", err
	}
	git := filepath.Join(folder, "gitconfig")
	err = os.WriteFile(git, []byte(gitConfig), 0600)
	if err != nil {
		return folder, err
	}
	for _, name := range cleared {
		err = os.Unsetenv(name)
		if err != nil {
			return folder, err
		}
	}
	for name, value := range map[string]string{
		"XDG_CONFIG_HOME":     filepath.Join(folder, "config"),
		"GH_CONFIG_DIR":       filepath.Join(folder, "config", "gh"),
		"GIT_CONFIG_GLOBAL":   git,
		"GIT_CONFIG_NOSYSTEM": "1",
		"HTTP_PROXY":          Unreachable,
		"HTTPS_PROXY":         Unreachable,
		"http_proxy":          Unreachable,
		"https_proxy":         Unreachable,
		"NO_PROXY":            "",
		"no_proxy":            "",
	} {
		err = os.Setenv(name, value)
		if err != nil {
			return folder, err
		}
	}
	return folder, nil
}
