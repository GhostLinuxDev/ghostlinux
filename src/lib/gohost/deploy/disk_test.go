package deploy

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskPartName(t *testing.T) {
	for rel, want := range map[string]string{
		"boot":                               "boot",
		"boot/grub/grubenv":                  "boot",
		"releases/abc/app":                   "releases",
		"services":                           "services",
		"services/do-agent":                  "services",
		"services/do-agent/releases/abc/app": "services",
		"gohost/tls/acme_account+key":        "other",
		"lost+found":                         "other",
		"settings.json":                      "other",
	} {
		got := diskPartName(rel)
		if got != want {
			t.Errorf("diskPartName(%q) = %q, want %q", rel, got, want)
		}
	}
}

func TestDiskUsage(t *testing.T) {
	root := t.TempDir()
	for path, size := range map[string]int{
		"boot/bzImage":                       200 << 10,
		"releases/abc/app":                   600 << 10,
		"releases/def/app":                   600 << 10,
		"services/do-agent/releases/abc/app": 400 << 10,
		"gohost/tls/acme_account+key":        1 << 10,
	} {
		full := filepath.Join(root, path)
		err := os.MkdirAll(filepath.Dir(full), 0700)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(full, make([]byte, size), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	used, err := diskUsage(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, part := range used {
		names = append(names, part.Name)
	}
	want := []string{"releases", "services", "boot", "other"}
	if len(names) != len(want) {
		t.Fatalf("parts %q, want %q", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("parts %q, want %q", names, want)
		}
	}
	if used[0].Bytes < 1200<<10 || used[1].Bytes < 400<<10 || used[2].Bytes < 200<<10 {
		t.Fatalf("usage %+v is less than the files written", used)
	}
}

// Include enough release files to measure the cost of repeated status polls.
func BenchmarkNodeStatus(b *testing.B) {
	root := b.TempDir()
	for i := range 100 {
		err := os.WriteFile(filepath.Join(root, fmt.Sprint(i)), nil, 0600)
		if err != nil {
			b.Fatal(err)
		}
	}
	s := &Server{Store: Store{Root: root, App: "demo", Keyring: testKeyring(b)}}
	s.Handler()
	r := httptest.NewRequest("GET", "/v1/status", nil)
	for b.Loop() {
		w := httptest.NewRecorder()
		s.status(&s.Store, w, r)
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
}

func TestStatusSnapshot(t *testing.T) {
	s := &Server{Store: Store{Root: t.TempDir(), Keyring: testKeyring(t)}}
	s.Handler()
	s.Restarts = func() uint64 {
		if !s.mu.TryLock() {
			t.Fatal("status collected restarts under deployment lock")
		}
		s.mu.Unlock()
		return 0
	}
	s.status(&s.Store, httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/status", nil))
	if err := os.Mkdir(filepath.Join(s.Root, "services"), 0700); err != nil {
		t.Fatal(err)
	}
	if len(s.usage.read(s.Root)) != 0 {
		t.Fatal("repeated poll rescanned disk")
	}
	service := &Store{usage: s.usage}
	service.diskChanged()
	if got := s.usage.read(s.Root); len(got) != 1 || got[0].Name != "services" {
		t.Fatalf("service change missed: %v", got)
	}
	s.usage.measured = time.Time{}
	if err := os.Remove(filepath.Join(s.Root, "services")); err != nil {
		t.Fatal(err)
	}
	if len(s.usage.read(s.Root)) != 0 {
		t.Fatal("expired usage was reused")
	}
}
