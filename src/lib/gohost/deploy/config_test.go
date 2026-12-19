package deploy

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigAppliesWithActivation(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	var activated []string
	var activateErr error
	s := &Server{Root: root, App: "demo", Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, Activate: func(id, _ string, _ time.Duration, _ Signer, persist func() error) error {
		// A candidate sees the staged config. A restart does not.
		candidate, err := os.ReadFile(ConfigPath(root, true))
		if err != nil {
			t.Errorf("candidate config: %v", err)
		}
		activated = append(activated, id+" "+string(candidate))
		if activateErr != nil {
			return activateErr
		}
		return persist()
	}}
	handler := s.Handler()
	activate := func(id string) {
		t.Helper()
		w := call(t, handler, http.MethodPost, "/v1/releases/"+id+"/activate", signedIntent(t, s, id))
		if w.Code != http.StatusAccepted {
			t.Fatalf("activate: %d %s", w.Code, w.Body)
		}
		settled(t, handler)
	}
	running := func() string {
		t.Helper()
		path := ConfigPath(root, false)
		if path == "" {
			return ""
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if ConfigPath(root, true) != "" {
		t.Fatal("a new store has a config")
	}
	w := call(t, handler, http.MethodPut, "/v1/config", "KEY=1\n")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pending":true`) {
		t.Fatalf("put config: %d %s", w.Code, w.Body)
	}
	if running() != "" {
		t.Fatal("a staged config reached restarts before an activation")
	}
	info, err := os.Stat(filepath.Join(root, stagedConfigFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("staged config mode: %v %v", info, err)
	}

	// The running release restarts to take a staged config.
	activate(goodRelease)
	if len(activated) != 1 || activated[0] != goodRelease+" KEY=1\n" || running() != "KEY=1\n" {
		t.Fatalf("after applying config: activated %q, running config %q", activated, running())
	}
	// With nothing staged, activating the running release does nothing.
	activate(goodRelease)
	if len(activated) != 1 {
		t.Fatalf("activated again without a change: %q", activated)
	}

	// A config the candidate fails with stays staged, and restarts keep the old one.
	// The first activation pruned the unused release, so upload it again.
	candidate := filepath.Join(root, "releases", newRelease)
	err = os.MkdirAll(candidate, 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(candidate, "app"), []byte("app"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	activateErr = errors.New("unhealthy")
	call(t, handler, http.MethodPut, "/v1/config", "KEY=2\n")
	activate(newRelease)
	status := readStatus(t, handler)
	if status.Current != goodRelease || running() != "KEY=1\n" || !s.configPending() {
		t.Fatalf("after a failed activation: %+v, running config %q", status, running())
	}

	// Sending the running config again clears the staged one.
	w = call(t, handler, http.MethodPut, "/v1/config", "KEY=1\n")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pending":false`) || s.configPending() {
		t.Fatalf("put running config: %d %s", w.Code, w.Body)
	}

	w = call(t, handler, http.MethodPut, "/v1/config", strings.Repeat("x", maxConfig+1))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized config: %d", w.Code)
	}
}
