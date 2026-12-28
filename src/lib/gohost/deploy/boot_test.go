package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	goodRelease   = strings.Repeat("a", 64)
	brokenRelease = strings.Repeat("b", 64)
	newRelease    = strings.Repeat("c", 64)
)

// brokenStore holds a good release, a new one, and one that has lost its app.
func brokenStore(t *testing.T, selection string) string {
	t.Helper()
	root := t.TempDir()
	for _, id := range []string{goodRelease, brokenRelease, newRelease} {
		dir := filepath.Join(root, "releases", id)
		err := os.MkdirAll(dir, 0755)
		if err != nil {
			t.Fatal(err)
		}
		if id == brokenRelease {
			continue
		}
		err = os.WriteFile(filepath.Join(dir, "app"), []byte("app"), 0755)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := os.WriteFile(filepath.Join(root, "selection"), []byte(selection), 0644)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

type reply struct {
	Releases     []string          `json:"releases"`
	Logs         []string          `json:"logs"`
	Restarts     *uint64           `json:"restarts"`
	Kind         string            `json:"kind"`
	KeyLists     map[string]uint64 `json:"key_lists"`
	Trust        nodeTrust         `json:"trust"`
	Current      string            `json:"current"`
	Previous     string            `json:"previous"`
	StartupError string            `json:"startup_error"`
	Activation   activation        `json:"activation"`
}

func call(t *testing.T, handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, asClient(httptest.NewRequest(method, path, strings.NewReader(body)), testKey))
	return w
}

// asClient makes r come from a client that presented key over mTLS.
func asClient(r *http.Request, key ed25519.PrivateKey) *http.Request {
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: key.Public()}}}
	return r
}

func readStatus(t *testing.T, handler http.Handler) reply {
	t.Helper()
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	var status reply
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// settled waits for an activation to finish and returns the status.
func settled(t *testing.T, handler http.Handler) reply {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		status := readStatus(t, handler)
		if status.Activation.State != "activating" {
			return status
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("activation did not finish")
	return reply{}
}

func succeed(_, _ string, _ time.Duration, _ Signer, persist func() error) error {
	return persist()
}

func TestDeployRecoversBadSelection(t *testing.T) {
	for _, test := range []struct {
		name, selection, want string
		bootError             error
	}{
		{name: "new node", want: "no release has been deployed"},
		{name: "corrupt selection", selection: "!!\n", want: "invalid release selection"},
		{name: "missing app", selection: brokenRelease + "\n\n", want: "executable is unavailable"},
		{name: "app did not start", selection: goodRelease + "\n\n", bootError: errors.New("no memory"), want: "no memory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := brokenStore(t, test.selection)
			if test.selection == "" {
				err := os.Remove(filepath.Join(root, "selection"))
				if err != nil {
					t.Fatal(err)
				}
			}
			s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, testPublic), BootError: test.bootError, Activate: succeed}
			handler := s.Handler()
			// Staging for an upload that arrives after startup.
			staging := filepath.Join(root, "releases", stagingPrefix+"1")
			err := os.Mkdir(staging, 0755)
			if err != nil {
				t.Fatal(err)
			}
			status := readStatus(t, handler)
			if status.Current != "" || status.Activation.State != "unavailable" || !strings.Contains(status.StartupError, test.want) {
				t.Fatalf("status on bad boot: %+v", status)
			}

			w := call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedIntent(t, s, newRelease))
			if w.Code != http.StatusAccepted {
				t.Fatalf("activate: %d %s", w.Code, w.Body)
			}
			status = settled(t, handler)
			if status.Current != newRelease || status.Activation.State != "active" || status.StartupError != "" {
				t.Fatalf("status after recovery: %+v", status)
			}
			// The damaged release goes, and upload staging is left alone.
			_, err = os.Stat(filepath.Join(root, "releases", brokenRelease))
			if !os.IsNotExist(err) {
				t.Fatalf("damaged release remains: %v", err)
			}
			_, err = os.Stat(staging)
			if err != nil {
				t.Fatalf("staging was pruned: %v", err)
			}
		})
	}
}

func TestStatusListsStoredReleases(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	if err := os.Rename(filepath.Join(root, "releases", newRelease), filepath.Join(root, "releases", "bootstrap")); err != nil {
		t.Fatal(err)
	}
	node := &Server{Root: root, App: "demo", Keyring: testKeyring(t)}
	handler := node.Handler()
	// Exclude the damaged release. Keep named bootstrap releases and full digests.
	got := readStatus(t, handler).Releases
	if len(got) != 2 || got[0] != goodRelease || got[1] != "bootstrap" {
		t.Fatalf("status releases: %v", got)
	}
	w := call(t, handler, http.MethodGet, "/v1/releases", "")
	want := `{"releases":[{"id":"` + goodRelease + `","sha256":"` + goodRelease + `"},{"id":"bootstrap"}]}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("legacy list: %d %s", w.Code, w.Body)
	}
}

func TestActivateNamedBootstrapRelease(t *testing.T) {
	const id = "bootstrap-v1"
	root := brokenStore(t, goodRelease+"\n"+id+"\n")
	if err := os.Rename(filepath.Join(root, "releases", newRelease), filepath.Join(root, "releases", id)); err != nil {
		t.Fatal(err)
	}
	s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, testPublic), Activate: succeed}
	handler := s.Handler()
	signed := signedIntent(t, s, id)
	for _, bad := range []struct {
		id   string
		code int
	}{{"another", http.StatusForbidden}, {"bad%2Fid", http.StatusBadRequest}} {
		w := call(t, handler, http.MethodPost, "/v1/releases/"+bad.id+"/activate", signed)
		if w.Code != bad.code {
			t.Fatalf("target %s: %d %s", bad.id, w.Code, w.Body)
		}
	}
	w := call(t, handler, http.MethodPost, "/v1/releases/"+id+"/activate", signed)
	if w.Code != http.StatusAccepted || settled(t, handler).Current != id {
		t.Fatalf("select bootstrap: %d %s", w.Code, w.Body)
	}
}

func TestRollbackRecoversBadRelease(t *testing.T) {
	root := brokenStore(t, brokenRelease+"\n"+goodRelease+"\n")
	var checked string
	s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, testPublic), Activate: func(id, path string, _ time.Duration, _ Signer, persist func() error) error {
		checked = id + path
		return persist()
	}}
	handler := s.Handler()
	w := call(t, handler, http.MethodPost, "/v1/rollback", signedIntent(t, s, goodRelease))
	if w.Code != http.StatusAccepted {
		t.Fatalf("rollback: %d %s", w.Code, w.Body)
	}
	status := settled(t, handler)
	if status.Current != goodRelease || status.Previous != "" || status.StartupError != "" || checked != goodRelease+"/health" {
		t.Fatalf("status after rollback: %+v, checked %q", status, checked)
	}
}

func TestFailedRecoveryKeepsStartupError(t *testing.T) {
	root := brokenStore(t, brokenRelease+"\n"+goodRelease+"\n")
	s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, testPublic), Activate: func(string, string, time.Duration, Signer, func() error) error {
		return errors.New("health check failed")
	}}
	handler := s.Handler()
	call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedIntent(t, s, newRelease))
	status := settled(t, handler)
	if status.Current != "" || status.Activation.State != "rolled_back" || status.StartupError == "" || status.Previous != goodRelease {
		t.Fatalf("status after failed recovery: %+v", status)
	}
}

// A running host still reports a selection it can no longer read.
func TestRunningHostReportsUnreadableSelection(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	handler := (&Server{Root: root, App: "demo", Keyring: testKeyring(t)}).Handler()
	err := os.WriteFile(filepath.Join(root, "selection"), []byte("!!\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
}

// Uploading a release again repairs a damaged copy of it.
func TestPublishReplacesDamagedRelease(t *testing.T) {
	root := brokenStore(t, brokenRelease+"\n\n")
	partial := filepath.Join(root, "releases", brokenRelease, "manifest.json")
	err := os.WriteFile(partial, []byte("damaged"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Root: root, App: "demo", Keyring: testKeyring(t, public)}
	files := map[string][]byte{"app": []byte("app"), "manifest": []byte("{}"), "signature": ed25519.Sign(private, []byte("{}"))}
	publish(t, s, brokenRelease, files)
	err = s.checkReleaseLayout(brokenRelease)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSelectedReportsHowToRecover(t *testing.T) {
	root := brokenStore(t, brokenRelease+"\n\n")
	_, err := Selected(root)
	path := filepath.Join(root, "releases", brokenRelease, "app")
	if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "roll back") {
		t.Fatalf("missing executable: %v", err)
	}
}
