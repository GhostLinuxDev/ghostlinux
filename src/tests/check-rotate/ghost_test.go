package main

import (
	"slices"
	"testing"
)

func TestWithoutGhostVariables(t *testing.T) {
	got := withoutGhostVariables([]string{"PATH=/bin", "GHOST_PASSPHRASE=operator", "GHOST_ROOT_PASSPHRASE=operator", "GHOST_NEW_ROOT_PASSPHRASE=operator", "HOME=/tmp"})
	if !slices.Equal(got, []string{"PATH=/bin", "HOME=/tmp"}) {
		t.Fatalf("rotation environment: %q", got)
	}
}
