package nodeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWorkloadPath(t *testing.T) {
	client := Client{app: "agent", kind: "service"}
	for _, path := range []string{"/status", "/releases", "/releases/abc", "/releases/abc/activate"} {
		if got := client.WorkloadPath(path); got != "/v1/services/agent"+path+"?kind=service" {
			t.Errorf("service path: %s", got)
		}
	}
}

func TestRequestSendsFileBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app")
	testutil.NoError(t, os.WriteFile(path, []byte("the app"), 0755))
	body, err := NewFileBody(path, []byte("head "), []byte(" tail"))
	testutil.NoError(t, err)
	defer body.Close()
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		data, err := io.ReadAll(r.Body)
		testutil.NoError(t, err)
		if string(data) != "head the app tail" || int64(len(data)) != r.ContentLength {
			t.Errorf("sent %q with a length of %d", data, r.ContentLength)
		}
		if r.GetBody == nil {
			t.Error("the body cannot be read again")
		} else {
			again, err := r.GetBody()
			testutil.NoError(t, err)
			replayed, err := io.ReadAll(again)
			again.Close()
			if err != nil || string(replayed) != "head the app tail" {
				t.Errorf("the body read again gave %q, %v", replayed, err)
			}
			testutil.NoError(t, os.Remove(path))
			missing, err := r.GetBody()
			if missing != nil || !os.IsNotExist(err) {
				t.Errorf("retry without the file returned %T, %v", missing, err)
			}
		}
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	})
	client := &Client{baseURL: "https://node.test", http: &http.Client{Transport: transport}}
	testutil.NoError(t, client.Request(context.Background(), http.MethodPut, "/v1/releases/abc", "application/octet-stream", body, nil))
}

func TestRenewalDue(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{NotBefore: start, NotAfter: start.AddDate(0, 0, 100)}
	if RenewalDue(nil, start) || RenewalDue(certificate, start.AddDate(0, 0, 49)) {
		t.Error("renewal due in the first half of a certificate's life")
	}
	if !RenewalDue(certificate, start.AddDate(0, 0, 51)) || !RenewalDue(certificate, start.AddDate(0, 0, 200)) {
		t.Error("renewal not due in the second half of a certificate's life")
	}
	if DaysLeft(certificate, start.AddDate(0, 0, 90)) != 10 {
		t.Errorf("days left: %d", DaysLeft(certificate, start.AddDate(0, 0, 90)))
	}
}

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

func TestMeasureRestart(t *testing.T) {
	boot := BootTimes{Stopping: 1200, Kernel: 900, Disk: 100, App: 2200, API: 100}
	uptime := int64(3800)
	// The reply arrived 500ms after the API became ready.
	times := MeasureRestart(10500*time.Millisecond, Status{Boot: boot, UptimeMS: uptime})
	// 10s to the API, less 0.25s waiting, 1.2s stopping and 3.3s booting.
	if times.Total != 10000 || times.BeforeKernel != 5250 {
		t.Fatalf("times: %+v", times)
	}
	want := "back in 10.0s: stopping 1.2s, firmware and GRUB about 5.2s, kernel and DHCP 0.9s, disk 0.1s, settings and app 2.2s, deploy API 0.1s"
	if times.String() != want {
		t.Errorf("got  %s\nwant %s", times, want)
	}
	// Without a record of the stop, nothing is said of it.
	boot.Stopping = 0
	times = MeasureRestart(10500*time.Millisecond, Status{Boot: boot, UptimeMS: uptime})
	if times.String() != "back in 10.0s: kernel and DHCP 0.9s, disk 0.1s, settings and app 2.2s, deploy API 0.1s" {
		t.Errorf("without stopping: %s", times)
	}
}

func TestTrustKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	testutil.NoError(t, err)
	connect := func(fingerprint string) (*Client, error) {
		config := &tls.Config{MinVersion: tls.VersionTLS13}
		client := &Client{http: &http.Client{Transport: &http.Transport{TLSClientConfig: config}}}
		client.TrustKey(fingerprint)
		near, far := net.Pipe()
		defer near.Close()
		defer far.Close()
		server := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		go func() {
			_ = server.Handshake()
			// Read the alert a client sends when it refuses the key.
			_, _ = io.Copy(io.Discard, far)
		}()
		return client, tls.Client(near, config).Handshake()
	}

	client, err := connect(identity.Fingerprint(key.Public()))
	if err != nil {
		t.Fatalf("refused the trusted key: %v", err)
	}
	if client.Peer == nil || identity.Fingerprint(client.Peer.PublicKey) != identity.Fingerprint(key.Public()) {
		t.Error("the client did not keep the certificate the host presented")
	}
	client, err = connect(identity.Fingerprint(other.Public()))
	if err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("a host presenting another key gave %v", err)
	}
	if client.Peer != nil {
		t.Error("the client kept the certificate of a host it refused")
	}
}

func TestInspectUsesStatusReleases(t *testing.T) {
	for _, ids := range []string{`[]`, `["bootstrap"]`} {
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.RequestURI() != "/v1/services/git/status?kind=helper" {
				t.Fatalf("unexpected request %s", r.URL)
			}
			data := `{"app":"git","kind":"helper","nonce":"one-time","releases":` + ids + `}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
		})
		client := Client{baseURL: "https://node.test", app: "git", kind: "helper", http: &http.Client{Transport: transport}}
		status, err := client.Inspect(t.Context())
		if err != nil || status.Releases == nil || status.Nonce != "" || (ids == "[]") != (len(status.Releases) == 0) {
			t.Fatalf("inspect %s: %+v, %v", ids, status, err)
		}
	}
}

// Old nodes can still be inspected, including releases without a digest.
func TestInspectOldNode(t *testing.T) {
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var data string
		switch r.URL.Path {
		case "/v1/status":
			data = `{"app":"demo","nonce":"one-time"}`
		case "/v1/releases":
			data = `{"releases":[{"id":"bootstrap"},{"id":"abc","sha256":"abc"}]}`
		default:
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	client := Client{baseURL: "https://node.test", app: "demo", http: &http.Client{Transport: transport}}
	status, err := client.Inspect(t.Context())
	if err != nil || status.Nonce != "" || !slices.Equal(status.Releases, []string{"abc", "bootstrap"}) {
		t.Fatalf("inspect: %+v, %v", status, err)
	}
	_, err = client.AppStatus(t.Context())
	if !errors.Is(err, ErrOldImage) {
		t.Fatalf("app status: %v", err)
	}
}
