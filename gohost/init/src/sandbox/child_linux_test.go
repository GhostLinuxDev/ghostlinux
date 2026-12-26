package sandbox

import (
	"strings"
	"testing"
)

func TestReleaseAppArguments(t *testing.T) {
	// An invalid ID stops a complete command before it can mount anything.
	args := App("bad/id", "", "", nil).Args
	for n := 2; n < 5; n++ {
		err := ExecChild(args[:n])
		if err == nil || !strings.Contains(err.Error(), "--release-app") {
			t.Fatalf("truncated command %q: %v", args[:n], err)
		}
	}
	err := ExecChild(args)
	if err == nil || err.Error() != "invalid release ID" {
		t.Fatalf("empty config and volume should reach release validation: %v", err)
	}
}
