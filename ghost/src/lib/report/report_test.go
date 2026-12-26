package report

import (
	"strings"
	"testing"
)

func TestLogs(t *testing.T) {
	lines := []string{"one", "two", "\x1b]0;title\athree"}
	for limit, want := range map[int]string{
		0: "Recent logs:\n  one\n  two\n  ]0;titlethree\n",
		2: "Recent logs:\n  two\n  ]0;titlethree\n",
	} {
		var out strings.Builder
		Logs(&out, lines, limit)
		if out.String() != want {
			t.Errorf("limit %d: %q", limit, out.String())
		}
	}
	var out strings.Builder
	Logs(&out, nil, 0)
	if out.Len() != 0 {
		t.Errorf("no logs printed %q", out.String())
	}
}

func TestKernelName(t *testing.T) {
	if got := KernelName("7.3.7", "903af9ff638e"); got != "Linux 7.3.7, 903af9ff638e" {
		t.Errorf("with a release: %q", got)
	}
	if got := KernelName("", "903af9ff638e"); got != "903af9ff638e" {
		t.Errorf("without a release: %q", got)
	}
}

func TestPrintResults(t *testing.T) {
	results := []HostStatus{{Host: "one"}}
	for _, test := range []struct {
		host    string
		results []HostStatus
		prefix  string
	}{
		{"", nil, ""},
		{"", results, `[{"host":"one",`},
		{"one", results, `{"app":`},
	} {
		var out strings.Builder
		err := PrintResults(&out, test.results, test.host)
		if err != nil || !strings.HasPrefix(out.String(), test.prefix) || test.prefix == "" && out.Len() != 0 {
			t.Errorf("results for %q: %s, %v", test.host, out.String(), err)
		}
	}
}
