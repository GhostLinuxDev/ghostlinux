package outputlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
)

// What a command prints, on either stream, is in its log once it stops, and
// the next run of the command replaces it.
func TestOutputLogKeepsWhatIsPrinted(t *testing.T) {
	dir := t.TempDir()
	stdout, stderr := os.Stdout, os.Stderr
	for _, word := range []string{"first", "second"} {
		var log Log
		log.Start(AppFolder(dir), []string{"status", "--host", "prod"})
		fmt.Println(word, "line")
		fmt.Fprintln(os.Stderr, word, "warning")
		log.Stop()
		log.Stop()
		if os.Stdout != stdout || os.Stderr != stderr {
			t.Fatal("the terminal was not given back")
		}
		data, err := os.ReadFile(filepath.Join(dir, "build", "log", "ghost-status.log"))
		testutil.NoError(t, err)
		got := string(data)
		if !strings.HasPrefix(got, "ghost status --host prod, at ") {
			t.Errorf("the log starts %q", got)
		}
		for _, want := range []string{word + " line\n", word + " warning\n"} {
			if !strings.Contains(got, want) {
				t.Errorf("the log has no %q: %q", want, got)
			}
		}
		if word == "second" && strings.Contains(got, "first") {
			t.Errorf("the log kept an earlier run: %q", got)
		}
	}
}

// A log that cannot be written stops no command.
func TestOutputLogThatCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "build"), nil, 0600)
	testutil.NoError(t, err)
	stdout := os.Stdout
	var log Log
	log.Start(AppFolder(dir), []string{"status"})
	if os.Stdout != stdout {
		t.Error("output was redirected with no log to hold it")
	}
	log.Stop()
}
