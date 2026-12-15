package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func TestDeployOverMTLS(t *testing.T) {
	// It opens a local listener, which a sandboxed test run refuses, so it
	// runs where one can be opened, as in CI.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot open a local listener: %v", err)
	}
	probe.Close()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	credentials := filepath.Join(dir, "credentials", "deploy")
	for _, path := range []string{bin, credentials} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	public, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(credentials, "key"), privateKey.Seed())
	giveKeyList(t, filepath.Dir(credentials))
	binary := []byte("test app")
	sum := sha256.Sum256(binary)
	hash := hex.EncodeToString(sum[:])
	manifest, err := json.Marshal(releaseManifest{Schema: 1, App: "demo", SHA256: hash, Size: int64(len(binary))})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, manifest)
	write(filepath.Join(bin, "app"), binary)
	write(filepath.Join(bin, "manifest.json"), manifest)
	write(filepath.Join(bin, "manifest.sig"), signature)

	var uploaded, activated, rolledBack, configSent atomic.Bool
	// authorized reports whether a request carries an intent signed for this
	// host's one-time value, the release and an empty config.
	const nonce = "one-time value"
	authorized := func(r *http.Request, release string) bool {
		var request intent.Signed
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			return false
		}
		signed, err := request.Verify(public)
		return err == nil && configSent.Load() && reflect.DeepEqual(signed, intent.Intent{Schema: 1, App: "demo", Release: release,
			Config: intent.ConfigHash(nil), Nonce: nonce, HealthPath: "/health", HealthTimeout: "15s"})
	}
	var statusRequests atomic.Int32
	path := "/v1/releases/" + hash
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client identity", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/status":
			statusRequests.Add(1)
			status := deployStatus{App: "demo", Current: "v1", Nonce: nonce, Updates: &nodeUpdates{}}
			if activated.Load() {
				status.Current = hash
				status.Selected = hash
				status.Previous = "v1"
				status.Activation.SHA256 = hash
				status.Activation.State = "active"
			}
			if rolledBack.Load() {
				status.Selected = "v1"
				status.Activation.SHA256 = "v1"
				status.Activation.State = "pending_restart"
			}
			json.NewEncoder(w).Encode(status)
		case "PUT /v1/config":
			// A service without a config sends an empty one.
			data, err := io.ReadAll(r.Body)
			if err != nil || len(data) != 0 {
				http.Error(w, "expected an empty config", http.StatusBadRequest)
				return
			}
			configSent.Store(true)
			io.WriteString(w, `{"pending":false}`)
		case "GET /v1/releases":
			io.WriteString(w, `{"releases":[]}`)
		case "PUT " + path:
			for _, file := range []struct {
				field string
				want  []byte
			}{{"app", binary}, {"manifest", manifest}, {"signature", signature}} {
				part, _, err := r.FormFile(file.field)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				data, err := io.ReadAll(part)
				part.Close()
				if err != nil || !bytes.Equal(data, file.want) {
					http.Error(w, "invalid "+file.field, http.StatusBadRequest)
					return
				}
			}
			uploaded.Store(true)
			w.WriteHeader(http.StatusCreated)
		case "POST " + path + "/activate":
			if !uploaded.Load() || !authorized(r, hash) {
				http.Error(w, "activation prerequisites missing", http.StatusBadRequest)
				return
			}
			activated.Store(true)
			w.WriteHeader(http.StatusAccepted)
		case "POST /v1/rollback":
			if !authorized(r, "v1") {
				http.Error(w, "invalid rollback target", http.StatusBadRequest)
				return
			}
			rolledBack.Store(true)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{nodeCertificate(t, privateKey, "127.0.0.1")}}
	deploykey.RequireClient(server.TLS, []ed25519.PublicKey{public})
	server.StartTLS()
	defer server.Close()

	app := config.App{
		Name: "demo", Secrets: "credentials",
		Hosts: map[string]config.Host{
			"test":  {Address: strings.TrimPrefix(server.URL, "https://")},
			"other": {Address: strings.TrimPrefix(server.URL, "https://")},
			"local": {Address: "invalid test address", Manual: true},
		},
	}
	if err := deploy(dir, app, deployOptions{noBuild: true, dryRun: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if uploaded.Load() || activated.Load() || configSent.Load() || statusRequests.Load() != 2 {
		t.Fatal("dry run must check each host not marked manual, without mutating any")
	}
	if err := deploy(dir, app, deployOptions{host: "other", noBuild: true, dryRun: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if statusRequests.Load() != 3 {
		t.Fatal("dry run must check only the host named")
	}
	if err := deploy(dir, app, deployOptions{host: "missing", noBuild: true, dryRun: true, timeout: 5 * time.Second}); err == nil {
		t.Fatal("deploy to a host not in the config must fail")
	}
	if err := deploy(dir, app, deployOptions{noBuild: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if !uploaded.Load() || !activated.Load() {
		t.Fatal("release was not uploaded and activated")
	}
	if err := rollback(dir, app, deployOptions{timeout: 5 * time.Second}, ""); err != nil {
		t.Fatal(err)
	}
	if !rolledBack.Load() {
		t.Fatal("previous release was not selected")
	}
}

// Signing needs the deploy key.
func TestAuthorizeNeedsKey(t *testing.T) {
	app := config.App{Name: "demo", Secrets: "missing", Health: config.Health{Path: "/health", Timeout: "15s"}}
	_, err := authorize(t.TempDir(), app, "production", "one-time value", "v1", nil)
	if exit.Code(err) != exit.CodeFailed {
		t.Fatalf("signing without a key: %v", err)
	}
}

// With no host named a command acts on every host that is not marked manual,
// in name order, and --host names one, which may be manual.
func TestTargetHosts(t *testing.T) {
	app := config.App{Hosts: map[string]config.Host{
		"production": {Address: "a:1"},
		"api2":       {Address: "b:1"},
		"local":      {Address: "c:1", Manual: true},
	}}
	names, err := targetHosts(app, "")
	if err != nil || strings.Join(names, " ") != "api2 production" {
		t.Fatalf("every host = %q, %v", names, err)
	}
	names, err = targetHosts(app, "local")
	if err != nil || strings.Join(names, " ") != "local" {
		t.Fatalf("a manual host named = %q, %v", names, err)
	}
	_, err = targetHosts(app, "missing")
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("a host not in the config: %v", err)
	}
	_, err = targetHosts(config.App{Hosts: map[string]config.Host{"local": {Address: "c:1", Manual: true}}}, "")
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("only manual hosts: %v", err)
	}
}

// A refused connection says that the node may be restarting, with its window
// when ghost.json names one, and other errors say nothing more.
func TestRestartHint(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	hint := restartHint(refused, "mon 22:30")
	if !strings.Contains(hint, "may be restarting") || !strings.Contains(hint, "mon 22:30 UTC") {
		t.Errorf("with a window: %q", hint)
	}
	hint = restartHint(refused, "")
	if !strings.Contains(hint, "may be restarting") || strings.Contains(hint, "UTC") {
		t.Errorf("without a window: %q", hint)
	}
	hint = restartHint(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ETIMEDOUT)}, "mon 22:30")
	if hint != "" {
		t.Errorf("a timeout: %q", hint)
	}
}
