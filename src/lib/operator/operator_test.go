package operator

import (
	"path/filepath"
	"testing"
)

func TestDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	got, err := Dir()
	want := filepath.Join(home, ".config", "ghost")
	if err != nil || got != want {
		t.Errorf("Dir() = %q, %v; want %q", got, err, want)
	}

	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	got, err = Dir()
	want = filepath.Join(config, "ghost")
	if err != nil || got != want {
		t.Errorf("with XDG_CONFIG_HOME, Dir() = %q, %v; want %q", got, err, want)
	}

	// A relative XDG_CONFIG_HOME is invalid, and ignored.
	t.Setenv("XDG_CONFIG_HOME", "relative")
	got, err = Dir()
	want = filepath.Join(home, ".config", "ghost")
	if err != nil || got != want {
		t.Errorf("with a relative XDG_CONFIG_HOME, Dir() = %q, %v; want %q", got, err, want)
	}
}
