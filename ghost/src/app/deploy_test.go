package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testkeys"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func TestDeploy(t *testing.T) {
	t.Run("over mTLS", func(t *testing.T) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		secrets := filepath.Join(dir, "credentials")
		testutil.NoError(t, os.MkdirAll(bin, 0700))
		write := func(path string, data []byte) {
			t.Helper()
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}

		public, privateKey := testkeys.DeployKey(t, secrets)
		testkeys.GiveKeyList(t, secrets)
		binary := []byte("test app")
		sum := sha256.Sum256(binary)
		hash := hex.EncodeToString(sum[:])
		manifest, err := json.Marshal(apprelease.Manifest{Schema: 1, App: "demo", SHA256: hash, Size: int64(len(binary))})
		testutil.NoError(t, err)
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
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, "missing client identity", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.Method + " " + r.URL.Path {
			case "GET /v1/status":
				statusRequests.Add(1)
				status := nodeclient.Status{App: "demo", Current: "v1", Nonce: nonce, Updates: &nodeclient.Updates{}}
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
		})
		serverTLS := &tls.Config{Certificates: []tls.Certificate{nodeCertificate(t, privateKey, "127.0.0.1")}}
		deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
		serveTLS(t, serverTLS, handler)

		app := config.App{
			Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{
				"test":  {Address: "127.0.0.1:44678"},
				"other": {Address: "127.0.0.1:44678"},
				"local": {Address: "invalid test address", Manual: true},
			},
		}
		if err := runDeploy(dir, app, hosts.Options{Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err != nil {
			t.Fatal(err)
		}
		if uploaded.Load() || activated.Load() || configSent.Load() || statusRequests.Load() != 2 {
			t.Fatal("dry run must check each host not marked manual, without mutating any")
		}
		if err := runDeploy(dir, app, hosts.Options{Host: "other", Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err != nil {
			t.Fatal(err)
		}
		if statusRequests.Load() != 3 {
			t.Fatal("dry run must check only the host named")
		}
		if err := runDeploy(dir, app, hosts.Options{Host: "missing", Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err == nil {
			t.Fatal("deploy to a host not in the config must fail")
		}
		if err := runDeploy(dir, app, hosts.Options{Timeout: 5 * time.Second}, deployOptions{noBuild: true}); err != nil {
			t.Fatal(err)
		}
		if !uploaded.Load() || !activated.Load() {
			t.Fatal("release was not uploaded and activated")
		}
		if err := runRollback(dir, app, hosts.Options{Timeout: 5 * time.Second}, ""); err != nil {
			t.Fatal(err)
		}
		if !rolledBack.Load() {
			t.Fatal("previous release was not selected")
		}
	})
	// A release with max_release_mb goes only to a node that takes that much.
	t.Run("release limit", func(t *testing.T) {
		for _, test := range []struct {
			name    string
			asked   int64
			node    int64
			wantErr string
		}{
			{"none to an older node", 0, 0, ""},
			{"none to a newer node", 0, 500, ""},
			{"some to a newer node", 32, 500, ""},
			{"some to an older node", 32, 0, "upgrade it first"},
			{"more than the node takes", 64, 32, "up to 32"},
		} {
			manifest := appbuild.Manifest{Manifest: apprelease.Manifest{MaxReleaseMB: test.asked}}
			status := nodeclient.Status{MaxReleaseMB: test.node}
			err := checkReleaseLimitOn("production", manifest, status)
			if test.wantErr == "" {
				if err != nil {
					t.Errorf("%s: %v", test.name, err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
			}
		}
	})

}
