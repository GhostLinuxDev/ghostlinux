package app

import (
	"slices"
	"testing"
)

func TestAppEnvironmentHoldsOnlyWhatAnAppIsGiven(t *testing.T) {
	t.Setenv("HOME", "/")
	t.Setenv("TERM", "linux")
	t.Setenv("BOOT_IMAGE", "/boot/bzImage")
	t.Setenv("GOHOST_APP_IPV4", "203.0.113.7")
	t.Setenv("GOHOST_APP_DEBUG", "1")
	t.Setenv("GOHOST_RELEASE", "2026.12.6")

	got := appEnvironment("4100")
	want := []string{"PORT=4100", "GOHOST_APP_IPV4=203.0.113.7", "GOHOST_APP_DEBUG=1", "GOHOST_RELEASE=2026.12.6"}
	if !slices.Equal(got, want) {
		t.Fatalf("appEnvironment = %q, want %q", got, want)
	}
}

func TestAppEnvironmentIsEmptyAndNotNilWhenNothingIsSet(t *testing.T) {
	t.Setenv("HOME", "/")
	t.Setenv("GOHOST_APP_IPV4", "")
	t.Setenv("GOHOST_APP_DEBUG", "")
	t.Setenv("GOHOST_RELEASE", "")

	got := appEnvironment("")
	// A nil environment would have exec pass on all of GoHost's.
	if got == nil {
		t.Fatal("appEnvironment = nil, want an empty list")
	}
	if len(got) != 0 {
		t.Fatalf("appEnvironment = %q, want none", got)
	}
}
