package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testkeys"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

func newStore(t *testing.T, dir string) (string, *identity.Node) {
	t.Helper()
	store := filepath.Join(dir, "store")
	testutil.NoError(t, os.MkdirAll(filepath.Join(store, "releases"), 0755))
	node, err := identity.Load(filepath.Join(store, "identity"))
	testutil.NoError(t, err)
	return store, node
}

func serveNode(t *testing.T, node *identity.Node, api *hostapi.Server, allow func(ed25519.PublicKey) error) {
	t.Helper()
	config := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(config, allow)
	serveTLS(t, config, api.Handler())
}

// serveTLS connects the CLI to a real TLS server without opening a TCP port.
func serveTLS(t *testing.T, config *tls.Config, handler http.Handler) {
	t.Helper()
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	server := &http.Server{Handler: handler}
	go server.Serve(tls.NewListener(pipes, config))
	original := nodeclient.Dial
	nodeclient.Dial = pipes.dial
	t.Cleanup(func() {
		nodeclient.Dial = original
		server.Close()
	})
}

// Use buffered socket pairs. An unbuffered pipe can deadlock if the client rejects
// a certificate while the server is still writing.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// dial connects ghost to the server behind the listener.
func (l *pipeListener) dial(context.Context, string, string) (net.Conn, error) {
	sockets, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	var ends [2]net.Conn
	for i, socket := range sockets {
		file := os.NewFile(uintptr(socket), "socket pair")
		ends[i], err = net.FileConn(file)
		file.Close()
		if err != nil {
			return nil, err
		}
	}
	near, far := ends[0], ends[1]
	select {
	case l.conns <- far:
		return near, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// fakeService stands in for GoHost running a background service.
type fakeService struct {
	started []string
	stopped bool
}

func (f *fakeService) Start(id string) error {
	f.started = append(f.started, id)
	return nil
}

func (f *fakeService) Activate(id string, _ time.Duration, persist func() error) error {
	f.started = append(f.started, id)
	return persist()
}

func (f *fakeService) Stop() { f.stopped = true }

func (f *fakeService) Restarts() uint64 { return 0 }

func served(t *testing.T, node *identity.Node) *x509.Certificate {
	t.Helper()
	certificate, err := node.GetCertificate(nil)
	testutil.NoError(t, err)
	return certificate.Leaf
}

// bakedKeyring loads roots and the list as GoHost would at boot.
func bakedKeyring(t *testing.T, envelope keys.Envelope) *keys.Keyring {
	t.Helper()
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	testutil.NoError(t, err)
	roots, err := keys.ListRoots(envelope)
	testutil.NoError(t, err)
	_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
	testutil.NoError(t, err)
	return keyring
}

func nodeCertificate(t *testing.T, deploy ed25519.PrivateKey, names ...string) tls.Certificate {
	t.Helper()
	request, key := nodeRequest(t)
	_, certificate, err := nodecert.Issuer{Key: deploy}.Issue(request, names)
	testutil.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{certificate.Raw}, PrivateKey: key, Leaf: certificate}
}

// Simulate a supported node with no updates.
func noUpdates() any {
	return map[string]any{}
}

// nodeRequest returns a certificate request from a new key, as a node sends.
func nodeRequest(t *testing.T) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	testutil.NoError(t, err)
	request, err := x509.ParseCertificateRequest(der)
	testutil.NoError(t, err)
	return request, key
}

type testNode struct {
	dir     string
	app     config.App
	options hosts.Options
	agent   *fakeService
}

// enrolledNode starts a node and enrols it, as ghost enrol does.
func enrolledNode(t *testing.T) *testNode {
	t.Helper()
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials")
	testkeys.DeployKey(t, credentials)
	store, node := newStore(t, dir)
	agent := &fakeService{}
	keyring := bakedKeyring(t, testkeys.GiveKeyList(t, credentials))
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates, Relaxed: func() bool { return true },
		Configure: func(settings.Node) error { return nil },
		// The app's releases start at once and stay healthy.
		Activate: func(_, _ string, _ time.Duration, _ hostapi.Signer, persist func() error) error { return persist() },
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
			New: func(string, string, *logbuffer.Buffer) hostapi.Service { return agent }}}
	serveNode(t, node, api, keyring.Client)

	app := config.App{Name: "demo", Secrets: credentials,
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", HTTPS: "app.example.com"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	answers(t)
	testutil.NoError(t, runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()}))
	return &testNode{dir: dir, app: app, options: options, agent: agent}
}

// serviceFolder builds a test agent by copying a fixture into bin.
func serviceFolder(t *testing.T, secrets string, targets map[string]config.Host) (string, config.App) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	testutil.NoError(t, os.MkdirAll(dir, 0755))
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, "agent.elf"), testutil.Executable(t, false, "agent"), 0644))
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, makefileName), []byte("ghost-build:\n\tmkdir -p bin\n\tcp agent.elf bin/app\n"), 0644))
	return dir, config.App{Schema: 1, Name: "agent", Kind: config.KindService, Secrets: secrets, Hosts: targets}
}
