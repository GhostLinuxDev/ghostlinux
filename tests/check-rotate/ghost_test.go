package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestUseDisposableKey(t *testing.T) {
	c := checker{secrets: t.TempDir()}
	for _, label := range []string{"a", "b"} {
		key, err := newDeployKey(label)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.useDeployKey(key); err != nil {
			t.Fatal(err)
		}
		seed, err := os.ReadFile(filepath.Join(c.secrets, "deploy", "key"))
		if err != nil || !bytes.Equal(seed, key.seed) {
			t.Fatalf("wrong disposable key for %s: %v", label, err)
		}
	}
}
