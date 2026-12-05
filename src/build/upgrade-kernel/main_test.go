package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMakefilePins(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", pinsFile))
	if err != nil {
		t.Fatal(err)
	}
	versions := versionPin.FindAllSubmatch(source, -1)
	hashes := checksumPin.FindAllSubmatch(source, -1)
	if len(versions) != 1 || len(hashes) != 1 {
		t.Fatalf("found %d LINUX_VERSION and %d LINUX_SHA256 pins, want one of each", len(versions), len(hashes))
	}
	if !versionPattern.Match(versions[0][1]) || !hashPattern.Match(hashes[0][1]) {
		t.Errorf("invalid pins: %q %q", versions[0][1], hashes[0][1])
	}
}

func TestVerifyCachedArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("output", 0755); err != nil {
		t.Fatal(err)
	}
	const name = "linux-0.0.1.tar.xz"
	data := []byte("not really a kernel")
	if err := os.WriteFile(filepath.Join("output", name), data, 0644); err != nil {
		t.Fatal(err)
	}
	// A cached archive is checked locally, so no download URL is needed.
	good := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := verifyArchive(context.Background(), "", name, good, t.TempDir()); err != nil {
		t.Errorf("matching checksum: %v", err)
	}
	bad := fmt.Sprintf("%x", sha256.Sum256([]byte("other")))
	if err := verifyArchive(context.Background(), "", name, bad, t.TempDir()); err == nil {
		t.Error("mismatched checksum: expected an error")
	}
}
