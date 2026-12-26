package route

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	first := Target{Port: 31234, Limits: Limits{RequestTimeout: 3 * time.Second, MaxRequestBytes: 100}}
	second := Target{Port: 42345}
	if err := first.Publish(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, File)
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Read(dir); err != nil || got != first {
		t.Fatalf("first route %+v: %v", got, err)
	}
	if err := (Target{Port: 443}).Publish(dir); err == nil {
		t.Fatal("published privileged port")
	}
	if got, err := Read(dir); err != nil || got != first {
		t.Fatalf("failed update changed route %+v: %v", got, err)
	}
	if err := second.Publish(dir); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(path)
	if err != nil || os.SameFile(original, replacement) {
		t.Fatalf("expected replacement: %v", err)
	}
	if got, err := Read(dir); err != nil || got != second || got.Address() != "127.0.0.1:42345" {
		t.Fatalf("second route %+v: %v", got, err)
	}
}

func TestMalformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, File)
	for _, s := range []string{`{"port":44678}`, `{"port":65536}`, `{"port":80}`, `{"port":-1}`, `{"port":3000,"request_timeout":42}`, `{"port":3000,"max_request_bytes":-1}`, `{"port":3000}{}`, `{`, `{"port":3000}` + strings.Repeat(" ", 1024)} {
		if err := os.WriteFile(path, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
		if target, err := Read(dir); err == nil || target.Port != 0 {
			t.Errorf("accepted %.50q", s)
		}
	}
	if err := os.Rename(path, path+".other"); err != nil {
		t.Fatal(err)
	}
	if err := (Target{Port: 3000}).Publish(dir); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.Symlink(path, filepath.Join(other, File)); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(other); err == nil {
		t.Fatal("followed symlink")
	}
}
