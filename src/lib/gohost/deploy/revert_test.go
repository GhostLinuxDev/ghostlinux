package deploy

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// revertServer runs a store whose current release is "bad", activated with a
// /ready health check. The returned channel releases each activation with its
// result.
func revertServer(t *testing.T, selection string) (*Server, chan error) {
	t.Helper()
	root := t.TempDir()
	for _, id := range []string{"good", "bad"} {
		dir := filepath.Join(root, "releases", id)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "app"), []byte("app"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "selection"), []byte(selection), 0644); err != nil {
		t.Fatal(err)
	}
	results := make(chan error)
	s := &Server{Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)},
		Root: root, App: "demo",
		Activate: func(id, path string, timeout time.Duration, _ Signer, persist func() error) error {
			if id != "good" || path != "/ready" || timeout != 3*time.Second {
				t.Errorf("activate %q %q %s", id, path, timeout)
			}
			if err := <-results; err != nil {
				return err
			}
			return persist()
		},
	}
	s.Handler()
	s.health.path, s.health.timeout = "/ready", 3*time.Second
	return s, results
}

func finished(t *testing.T, s *Server) (activation, string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		result, running := s.result, s.running
		s.mu.Unlock()
		if result.State != "activating" {
			return result, running
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("revert did not finish")
	return activation{}, ""
}

func TestRevertSwitchesToPrevious(t *testing.T) {
	s, results := revertServer(t, "bad\ngood\n")
	// A later failed deploy must not change which health check the revert uses.
	s.result = activation{SHA256: "other", State: "rolled_back", HealthPath: "/missing"}
	if err := s.Revert("bad", "crashed"); err != nil {
		t.Fatal(err)
	}
	if err := s.Revert("bad", "crashed"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second revert: %v", err)
	}
	results <- nil
	result, running := finished(t, s)
	if running != "good" || result.SHA256 != "bad" || result.State != "rolled_back" || !strings.Contains(result.Error, "crashed") {
		t.Fatalf("running %q, result %+v", running, result)
	}
	// The crashing release is kept for inspection but cannot be rolled back to.
	current, previous, err := s.selection()
	if err != nil || current != "good" || previous != "" {
		t.Fatalf("selection: %q, %q, %v", current, previous, err)
	}
	if err := s.checkRelease("bad"); err != nil {
		t.Fatal(err)
	}
}

// A staged config has no signed intent behind it, so a revert must not start
// the previous release with it or keep it.
func TestRevertIgnoresStagedConfig(t *testing.T) {
	s, results := revertServer(t, "bad\ngood\n")
	err := os.WriteFile(filepath.Join(s.Root, configFile), []byte("A=signed\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.putConfig(w, asClient(httptest.NewRequest(http.MethodPut, "/v1/config", strings.NewReader("A=unsigned\n")), testKey))
	if w.Code != http.StatusOK || !s.configPending() {
		t.Fatalf("stage config: %d, pending %v", w.Code, s.configPending())
	}
	err = s.Revert("bad", "crashed")
	if err != nil {
		t.Fatal(err)
	}
	// The previous release is started after Revert returns, with this config.
	if got := ConfigPath(s.Root, true); got != filepath.Join(s.Root, configFile) {
		t.Fatalf("the previous release would start with %s", got)
	}
	// Nothing can be staged while the switch is running.
	w = httptest.NewRecorder()
	s.putConfig(w, asClient(httptest.NewRequest(http.MethodPut, "/v1/config", strings.NewReader("A=unsigned\n")), testKey))
	if w.Code != http.StatusConflict {
		t.Fatalf("config staged during a revert: %d", w.Code)
	}
	results <- nil
	_, running := finished(t, s)
	data, err := os.ReadFile(filepath.Join(s.Root, configFile))
	if err != nil || running != "good" || string(data) != "A=signed\n" || s.configPending() {
		t.Fatalf("running %q, config %q (%v), pending %v", running, data, err, s.configPending())
	}
}

func TestFailedRevertKeepsRunningRelease(t *testing.T) {
	s, results := revertServer(t, "bad\ngood\n")
	if err := s.Revert("bad", "crashed"); err != nil {
		t.Fatal(err)
	}
	results <- errors.New("health check failed")
	result, running := finished(t, s)
	if running != "bad" || result.State != "active" || !strings.Contains(result.Error, "health check failed") {
		t.Fatalf("running %q, result %+v", running, result)
	}
	current, previous, err := s.selection()
	if err != nil || current != "bad" || previous != "good" {
		t.Fatalf("selection: %q, %q, %v", current, previous, err)
	}
}

func TestRevertRefused(t *testing.T) {
	s, _ := revertServer(t, "bad\n\n")
	if err := s.Revert("bad", "crashed"); err == nil {
		t.Fatal("reverted without a previous release")
	}
	if s.result.State != "active" || !strings.Contains(s.result.Error, "no previous release") {
		t.Fatalf("result %+v", s.result)
	}
	s, _ = revertServer(t, "bad\ngood\n")
	if err := s.Revert("good", "crashed"); err == nil || s.result.Error != "" {
		t.Fatalf("reverted a release that is not running: %v, %+v", err, s.result)
	}
}
