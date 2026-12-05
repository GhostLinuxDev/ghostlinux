package terminal

import "testing"

func TestClean(t *testing.T) {
	got := Clean("a\x1b[31mred\a\x00\tb\x7f\u009b\xff\n")
	if got != "a[31mred\tb?" {
		t.Fatalf("cleaned = %q", got)
	}
}
