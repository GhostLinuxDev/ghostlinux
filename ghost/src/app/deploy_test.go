package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
			status := deployStatus{App: "demo", Current: "v1", Nonce: nonce}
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
	server.TLS = &tls.Config{}
	deploykey.RequireClient(server.TLS, []ed25519.PublicKey{public})
	server.StartTLS()
	defer server.Close()
	write(filepath.Join(credentials, "host-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))

	config := appConfig{
		Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{
			"test":  {Address: strings.TrimPrefix(server.URL, "https://")},
			"other": {Address: strings.TrimPrefix(server.URL, "https://")},
			"local": {Address: "invalid test address", Manual: true},
		},
		hostOrder: []string{"test", "other", "local"},
	}
	if err := deploy(dir, config, deployOptions{noBuild: true, dryRun: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if uploaded.Load() || activated.Load() || configSent.Load() || statusRequests.Load() != 1 {
		t.Fatal("dry run must check only the first host without mutating it")
	}
	if err := deploy(dir, config, deployOptions{host: "other", noBuild: true, dryRun: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if statusRequests.Load() != 2 {
		t.Fatal("dry run must check the host named")
	}
	if err := deploy(dir, config, deployOptions{host: "missing", noBuild: true, dryRun: true, timeout: 5 * time.Second}); err == nil {
		t.Fatal("deploy to a host not in the config must fail")
	}
	if err := deploy(dir, config, deployOptions{noBuild: true, timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if !uploaded.Load() || !activated.Load() {
		t.Fatal("release was not uploaded and activated")
	}
	if err := rollback(dir, config, deployOptions{timeout: 5 * time.Second}, ""); err != nil {
		t.Fatal(err)
	}
	if !rolledBack.Load() {
		t.Fatal("previous release was not selected")
	}
}

// A host that gives no one-time value runs an image too old to deploy to.
func TestAuthorizeNeedsOneTimeValue(t *testing.T) {
	config := appConfig{Name: "demo", Secrets: "missing", Health: health{Path: "/health", Timeout: "15s"}}
	_, err := authorize(t.TempDir(), config, "", "v1", nil)
	if !errors.Is(err, errOldImage) {
		t.Fatalf("no one-time value: %v", err)
	}
	_, err = authorize(t.TempDir(), config, "one-time value", "v1", nil)
	if exitCode(err) != 3 {
		t.Fatalf("signing without a key: %v", err)
	}
}

func TestHostOrder(t *testing.T) {
	data := []byte(`{"schema": 1, "hosts": {"production": {"address": "a:1"}, "api2": {"address": "b:1", "manual": true}, "local": {}}}`)
	names, err := hostOrder(data)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"production", "api2", "local"}) {
		t.Fatalf("hostOrder = %q", names)
	}
	names, err = hostOrder([]byte(`{"schema": 1}`))
	if err != nil || names != nil {
		t.Fatalf("hostOrder with no hosts = %q, %v", names, err)
	}
}
