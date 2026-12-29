// Package testenv isolates tests from operator credentials, Git settings and
// external HTTP services.
package testenv

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Unreachable fails nonlocal HTTP requests immediately.
const Unreachable = "http://127.0.0.1:9"

// Use a fixed Git identity and initial branch in tests.
const gitConfig = "[user]\n\tname = Ghost Test\n\temail = test@example.com\n[init]\n\tdefaultBranch = main\n"

// Never inherit operator passphrases or authentication tokens.
var cleared = []string{
	"GHOST_PASSPHRASE", "GHOST_ROOT_PASSPHRASE", "GHOST_NEW_ROOT_PASSPHRASE",
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN",
}

// Main isolates the process and exits with the test result.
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

// Isolate sets temporary config and Git defaults, clears credentials and blocks
// external HTTP via a proxy. The caller removes the returned directory.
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
		"GHOST_NO_KEYCHAIN":   "1",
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
