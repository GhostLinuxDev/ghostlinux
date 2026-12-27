package deploy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPruneOnlyAfterVerifiedActivation(t *testing.T) {
	root := t.TempDir()
	bad := strings.Repeat("b", 64)
	good := strings.Repeat("a", 64)
	for _, id := range []string{"v3", "v2", "v1", bad, good} {
		dir := filepath.Join(root, "releases", id)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "app"), []byte("app"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "selection"), []byte("v3\nv2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Root: root, App: "demo", Keyring: testKeyring(t, testPublic),
		Activate: func(id, path string, timeout time.Duration, _ Signer, persist func() error) error {
			if id == bad {
				return errors.New("health check failed")
			}
			return persist()
		},
	}
	s.Logs = func() []string { return []string{"recent line"} }
	h := s.Handler()
	status := httptest.NewRecorder()
	h.ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if !strings.Contains(status.Body.String(), `"logs":["recent line"]`) {
		t.Fatalf("status without logs: %s", status.Body)
	}
	activate := func(id, expected string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/releases/"+id+"/activate", strings.NewReader(signedIntent(t, s, id)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusAccepted {
			t.Fatalf("activation response: %d %s", w.Code, w.Body)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			s.mu.Lock()
			result := s.result
			s.mu.Unlock()
			if result.State == expected {
				if result.Error == "" && expected == "rolled_back" {
					t.Fatal("missing failed health diagnostic")
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("activation did not reach %s", expected)
	}
	activate(bad, "rolled_back")
	for _, id := range []string{"v3", "v2", "v1", bad, good} {
		if err := s.checkReleaseLayout(id); err != nil {
			t.Fatalf("failed activation removed %s", id)
		}
	}
	activate(good, "active")
	if s.health.Path != "/health" || s.health.Timeout != time.Second {
		t.Fatalf("running health check: %+v", s.health)
	}
	if got := HealthFor(root, good); got != s.health {
		t.Fatalf("saved health check: %+v, want %+v", got, s.health)
	}
	current, prior, err := s.selection()
	if err != nil || current != good || prior != "v3" {
		t.Fatalf("selection: %q, %q, %v", current, prior, err)
	}
	data, err := os.ReadFile(filepath.Join(root, "selection"))
	if err != nil || string(data) != good+"\nv3\n" {
		t.Fatalf("selection file: %q, %v", data, err)
	}
	for _, id := range []string{"v2", "v1", bad} {
		if _, err := os.Stat(filepath.Join(root, "releases", id)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be pruned: %v", id, err)
		}
	}
	// A selection keeps two releases, not three.
	if err := os.WriteFile(filepath.Join(root, "selection"), []byte(good+"\nv3\nv2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.selection(); err == nil {
		t.Fatal("read a selection of three releases")
	}
}

func TestRestoreHealth(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "releases", "app"), 0755); err != nil {
		t.Fatal(err)
	}
	s := &Server{Root: root, App: "demo"}
	s.prepare("app", nil)
	if s.health != (Health{Path: "/health", Timeout: 15 * time.Second}) {
		t.Fatalf("legacy health check: %+v", s.health)
	}
	want := Health{Path: "/ready", Timeout: 7 * time.Second}
	if err := saveHealth(root, "app", want); err != nil {
		t.Fatal(err)
	}
	s.prepare("app", nil)
	if s.health != want {
		t.Fatalf("restored health check: %+v, want %+v", s.health, want)
	}
}
