package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

// runMain makes the test binary run ghost itself, since main exits.
const runMain = "GHOST_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMain) == "1" {
		main()
		return
	}
	testenv.Main(m)
}

func TestMainExitCodes(t *testing.T) {
	for _, test := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"no command", nil, 0, "Usage: ghost <command>", ""},
		{"help", []string{"help"}, 0, "Usage: ghost <command>", ""},
		{"version", []string{"version"}, 0, "ghost ", ""},
		{"version as JSON", []string{"version", "-json"}, 0, `{"version":`, ""},
		{"unknown command", []string{"bogus"}, 2, "", `ghost: unknown command "bogus"`},
		{"unexpected argument", []string{"version", "extra"}, 2, "", `ghost: unexpected argument "extra"`},
		{"outside an app", []string{"status"}, 2, "", "ghost: "},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], test.args...)
			// An empty folder, so no app's config is found.
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), runMain+"=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			code := cmd.ProcessState.ExitCode()
			if code != test.code {
				t.Fatalf("exit code %d, want %d: %s", code, test.code, stderr.String())
			}
			if !strings.HasPrefix(stdout.String(), test.stdout) || (test.stdout == "" && stdout.Len() != 0) {
				t.Errorf("stdout %q", stdout.String())
			}
			if !strings.HasPrefix(stderr.String(), test.stderr) || (test.stderr == "" && stderr.Len() != 0) {
				t.Errorf("stderr %q", stderr.String())
			}
		})
	}
}
