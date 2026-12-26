package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	for _, text := range []string{"first version", "next"} {
		err := WriteFile(path, ".part-*", []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != text {
			t.Fatalf("read %q, %v", got, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private file: %v, %v", info, err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dest"), 0700); err != nil {
		t.Fatal(err)
	}
	// The final rename fails when the destination is a directory.
	if err := Replace(filepath.Join(dir, "dest"), ".part-*", nil); err == nil {
		t.Fatal("replaced a directory")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("abandoned temporary files: %v, %v", files, err)
	}
}
