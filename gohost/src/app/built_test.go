package app

import "testing"

func TestBuiltRelease(t *testing.T) {
	version, err := builtRelease("")
	if err != nil || !version.IsZero() {
		t.Fatalf("a build at no tag: %s %v", version, err)
	}
	version, err = builtRelease("r2026.12.8")
	if err != nil || version.String() != "2026.12.8" {
		t.Fatalf("r2026.12.8: %s %v", version, err)
	}
	for _, tag := range []string{"2026.12.8", "v0.1.2", "r2026.12", "rnext"} {
		_, err = builtRelease(tag)
		if err == nil {
			t.Errorf("took the tag %q", tag)
		}
	}
}
