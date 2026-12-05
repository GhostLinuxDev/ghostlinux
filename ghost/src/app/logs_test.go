package app

import (
	"strings"
	"testing"
)

func TestPrintLogs(t *testing.T) {
	lines := []string{"one", "two", "\x1b]0;title\athree"}
	for limit, want := range map[int]string{
		0: "Recent logs:\n  one\n  two\n  ]0;titlethree\n",
		2: "Recent logs:\n  two\n  ]0;titlethree\n",
	} {
		var out strings.Builder
		printLogs(&out, lines, limit)
		if out.String() != want {
			t.Errorf("limit %d: %q", limit, out.String())
		}
	}
	var out strings.Builder
	printLogs(&out, nil, 0)
	if out.Len() != 0 {
		t.Errorf("no logs printed %q", out.String())
	}
}
