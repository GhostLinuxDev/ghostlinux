package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// restartStatement returns a restart statement signed by key, for the host's
// current one-time value unless nonce names another.
func restartStatement(t *testing.T, s *Server, key ed25519.PrivateKey, nonce string) string {
	t.Helper()
	if nonce == "" {
		nonce = statusNonce(t, s)
	}
	signed, err := intent.SignRestart(key, intent.Restart{Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestRestart(t *testing.T) {
	s, handler, restarts := systemNode(t)
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	system, err := intent.SignSystem(testKey, intent.System{Component: intent.ComponentRelease, Nonce: statusNonce(t, s)})
	if err != nil {
		t.Fatal(err)
	}
	systemJSON, err := json.Marshal(system)
	if err != nil {
		t.Fatal(err)
	}
	// Each of these leaves the node running.
	for name, test := range map[string]struct {
		body string
		want int
	}{
		"another key":               {restartStatement(t, s, other, ""), 403},
		"an old value":              {restartStatement(t, s, testKey, "used before"), 403},
		"a system update statement": {string(systemJSON), 403},
		"a deploy intent":           {signedIntent(t, s, newRelease), 403},
		"no statement":              {"", 403},
		"something not a statement": {"[1, 2]", 400},
	} {
		w := call(t, handler, http.MethodPost, "/v1/system/restart", test.body)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, test.want)
		}
	}
	if len(restarts) != 0 {
		t.Fatal("a refused statement restarted the node")
	}

	statement := restartStatement(t, s, testKey, "")
	w := call(t, handler, http.MethodPost, "/v1/system/restart", statement)
	if w.Code != http.StatusAccepted {
		t.Fatalf("restart: %d %s", w.Code, w.Body)
	}
	select {
	case <-restarts:
	case <-time.After(time.Second):
		t.Fatal("the node was not told to restart")
	}
	// Nothing else starts once the node is restarting.
	w = call(t, handler, http.MethodPost, "/v1/system/restart", restartStatement(t, s, testKey, ""))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("a second restart: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedIntent(t, s, newRelease))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("an activation during the restart: %d %s", w.Code, w.Body)
	}
	if len(restarts) != 0 {
		t.Error("the node was told to restart twice")
	}

	// The restarted node has no memory of the first one, and the statement
	// does not work again.
	s.mu.Lock()
	s.restarting = false
	s.mu.Unlock()
	statusNonce(t, s)
	w = call(t, handler, http.MethodPost, "/v1/system/restart", statement)
	if w.Code != 403 {
		t.Errorf("a replayed restart: %d %s", w.Code, w.Body)
	}
}

// A restart waits for an upload, which it would lose.
func TestRestartWaitsForUpload(t *testing.T) {
	s, handler, restarts := systemNode(t)
	uploading.Lock()
	w := call(t, handler, http.MethodPost, "/v1/system/restart", restartStatement(t, s, testKey, ""))
	uploading.Unlock()
	if w.Code != 409 || len(restarts) != 0 {
		t.Fatalf("a restart during an upload: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/system/restart", restartStatement(t, s, testKey, ""))
	if w.Code != http.StatusAccepted {
		t.Fatalf("a restart after the upload: %d %s", w.Code, w.Body)
	}
}

func TestStatusReportsBootTimes(t *testing.T) {
	s, _, _ := systemNode(t)
	s.Boot = &BootTimes{Stopping: 1200, Kernel: 900, Disk: 100, App: 2200, API: 50}
	s.Uptime = func() time.Duration { return 4 * time.Second }
	var status struct {
		Boot     BootTimes `json:"boot"`
		UptimeMS int64     `json:"uptime_ms"`
	}
	w := call(t, s.Handler(), http.MethodGet, "/v1/status", "")
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Boot != *s.Boot || status.UptimeMS != 4000 {
		t.Fatalf("status gives %+v: %v", status, err)
	}
}

func TestStoppingRecord(t *testing.T) {
	root := t.TempDir()
	err := os.Mkdir(filepath.Join(root, "boot"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadStopping(root); got != 0 {
		t.Fatalf("with no record: %d", got)
	}
	err = WriteStopping(root, 1234*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadStopping(root); got != 1234 {
		t.Fatalf("read %d, want 1234", got)
	}
	// A boot reads the record once, so the next, after a power cycle, has none.
	if got := ReadStopping(root); got != 0 {
		t.Fatalf("read twice: %d", got)
	}
	err = os.WriteFile(filepath.Join(root, stopFile), []byte("soon\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadStopping(root); got != 0 {
		t.Fatalf("a damaged record: %d", got)
	}
}
