package fixture

import "testing"

func TestCommandLineHidesClaimCode(t *testing.T) {
	args := []string{"enrol", "--code", "first", "--host", "test", "--code=second"}
	if got := commandLine(args); got != "enrol --code [redacted] --host test --code=[redacted]" {
		t.Fatalf("logged command: %q", got)
	}
	if args[2] != "first" || args[5] != "--code=second" {
		t.Fatal("logging changed the CLI arguments")
	}
}
