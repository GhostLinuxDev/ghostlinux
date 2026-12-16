package live

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
)

func TestWithOutput(t *testing.T) {
	if withOutput(nil, nil) != nil {
		t.Fatal("no lines should add no attributes")
	}
	attributes := withOutput(events.ErrorAttributes(errors.New("exit status 2")), []string{"panic: boom", "goroutine 1 [running]:"})
	var output string
	err := json.Unmarshal(attributes["output"], &output)
	if err != nil || output != "panic: boom\ngoroutine 1 [running]:" || attributes["error"] == nil {
		t.Fatalf("attributes %s, error %v", attributes, err)
	}

	long := withOutput(nil, []string{strings.Repeat("a", 2000), "the end é"})
	err = json.Unmarshal(long["output"], &output)
	if err != nil || len(output) > maxOutput || !strings.HasSuffix(output, "the end é") {
		t.Fatalf("long output kept %d bytes ending %q, error %v", len(output), output[max(0, len(output)-12):], err)
	}
}
