package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	hostapi "github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// nodeRequest returns a certificate request from a new key, as a node sends.
func nodeRequest(t *testing.T) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request, key
}

func TestHostCA(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	_, found, err := loadHostCA(secrets)
	if err != nil || found {
		t.Fatalf("before a host CA exists: found %v, %v", found, err)
	}
	created, err := createHostCA(secrets, "ca passphrase")
	if err != nil {
		t.Fatal(err)
	}
	keyPath, _ := hostCAPaths(secrets)
	sealed, err := os.ReadFile(keyPath)
	info, statErr := os.Stat(keyPath)
	if err != nil || statErr != nil || !isSealed(sealed) || info.Mode().Perm() != 0600 {
		t.Fatalf("host CA key file: sealed %v, %v, %v, %v", isSealed(sealed), info, err, statErr)
	}
	_, err = createHostCA(secrets, "ca passphrase")
	if err == nil {
		t.Fatal("replaced an existing host CA")
	}

	// It has its own passphrase, not the deploy key's.
	answers(t, "ca passphrase")
	t.Setenv(hostCAKey.variable, "")
	t.Setenv(deployKey.variable, "the deploy key's passphrase")
	ca, found, err := loadHostCA(secrets)
	if err != nil || !found || !ca.certificate.Equal(created.certificate) {
		t.Fatalf("load host CA: found %v, %v", found, err)
	}
	t.Setenv(hostCAKey.variable, "wrong")
	_, _, err = loadHostCA(secrets)
	if err == nil {
		t.Fatal("loaded the host CA with a wrong passphrase")
	}

	request, _ := nodeRequest(t)
	chain, certificate, err := ca.issue(request, []string{"203.0.113.7", "node.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.certificate)
	for _, name := range []string{"203.0.113.7", "node.example.com"} {
		_, err = certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: name})
		if err != nil {
			t.Errorf("certificate for %s: %v", name, err)
		}
	}
	_, err = certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: "203.0.113.8"})
	if err == nil {
		t.Error("certificate is valid for another node's address")
	}
	lifetime := time.Until(certificate.NotAfter)
	if certificate.IsCA || lifetime > (nodeCertificateDays+1)*24*time.Hour || lifetime < (nodeCertificateDays-1)*24*time.Hour ||
		identity.Fingerprint(certificate.PublicKey) != identity.Fingerprint(request.PublicKey) {
		t.Fatalf("issued certificate: CA %v, lifetime %s", certificate.IsCA, lifetime)
	}
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("issued chain is not PEM")
	}

	// A node's certificate cannot sign for another node.
	_, nodeKey := nodeRequest(t)
	other, _ := nodeRequest(t)
	forged, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "forged"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"forged.test"},
	}, certificate, other.PublicKey, nodeKey)
	if err == nil {
		leaf, parseErr := x509.ParseCertificate(forged)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		intermediates := x509.NewCertPool()
		intermediates.AddCert(certificate)
		_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "forged.test"})
		if err == nil {
			t.Error("a node certificate signed for another name")
		}
	}

	request.Signature[0] ^= 1
	_, _, err = ca.issue(request, []string{"203.0.113.7"})
	if err == nil {
		t.Error("issued for a request its key did not sign")
	}
	request.Signature[0] ^= 1
	_, _, err = ca.issue(request, nil)
	if err == nil {
		t.Error("issued a certificate with no names")
	}

	// ghost trusts the CA once, beside what it trusted before.
	trust := filepath.Join(t.TempDir(), "host-ca.pem")
	err = os.WriteFile(trust, []byte("an earlier certificate"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err = trustHostCA(ca, trust)
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(trust)
	if err != nil || !strings.HasPrefix(string(data), "an earlier certificate\n") || strings.Count(string(data), "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("trust file: %q, %v", data, err)
	}
}

func TestCertificateNames(t *testing.T) {
	current := &x509.Certificate{DNSNames: []string{"old.example.com"}, IPAddresses: []net.IP{net.ParseIP("10.0.2.110")}}
	for _, test := range []struct {
		name, address, extra string
		renewing             bool
		want                 string
	}{
		{"address only", "203.0.113.7:44678", "", false, "203.0.113.7"},
		{"extra names", "node.example.com:44678", " 10.0.2.110, node.example.com ,", false, "node.example.com 10.0.2.110"},
		{"renewal keeps names", "203.0.113.7:44678", "", true, "203.0.113.7 old.example.com 10.0.2.110"},
		{"first enrolment ignores what is served", "203.0.113.7:44678", "", false, "203.0.113.7"},
	} {
		names, err := certificateNames(test.address, test.extra, test.renewing, current)
		if err != nil || strings.Join(names, " ") != test.want {
			t.Errorf("%s: %q, %v", test.name, names, err)
		}
	}
	_, err := certificateNames("203.0.113.7:44678", "https://node", false, nil)
	if err == nil {
		t.Error("accepted a URL as a certificate name")
	}
}

// pipeListener hands a server the far ends of socket pairs, so the test
// needs no port. A socket pair has buffers, as a network connection does: a
// client that refuses the server's certificate while the server is still
// sending would hang an unbuffered pipe.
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

// TestEnrol enrols a real node identity behind the deploy API, then renews
// it.
func TestEnrol(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials", "deploy")
	for _, path := range []string{credentials} {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		err := os.WriteFile(path, data, 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(credentials, "key"), private.Seed())
	// The host: a new node, with an empty release store, no settings, and
	// a key it has just made.
	store := filepath.Join(dir, "store")
	err = os.MkdirAll(filepath.Join(store, "releases"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	var configured []settings.Node
	agent := &fakeService{}
	api := &hostapi.Server{Root: store, Keys: []ed25519.PublicKey{public}, Identity: node,
		Configure: func(node settings.Node) error {
			configured = append(configured, node)
			return nil
		},
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keys: []ed25519.PublicKey{public},
			New: func(string) hostapi.Service { return agent }}}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, api.Keys)
	listener := tls.NewListener(pipes, serverTLS)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(listener)
	defer server.Close()
	originalDial := dialHost
	dialHost = pipes.dial
	t.Cleanup(func() { dialHost = originalDial })
	const address = "127.0.0.1:44678"

	config := appConfig{Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{"test": {Address: address, Name: "node-a"}}}
	options := deployOptions{timeout: 10 * time.Second, asJSON: true}
	t.Setenv(hostCAKey.variable, "ca passphrase")
	asked := answers(t)

	// A host that cannot be verified is not enrolled on a wrong fingerprint,
	// and with no terminal it needs one.
	err = enrol(dir, config, options, enrolOptions{fingerprint: "SHA256:someone else"})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled a host presenting another key: %v", err)
	}
	originalAskLine := askLine
	t.Cleanup(func() { askLine = originalAskLine })
	askLine = func(string) (string, error) { return "", errNoTerminal }
	err = enrol(dir, config, options, enrolOptions{})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled without a confirmed fingerprint: %v", err)
	}
	askLine = func(string) (string, error) { return "no", nil }
	err = enrol(dir, config, options, enrolOptions{})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled after the fingerprint was refused: %v", err)
	}

	// Until it is enrolled the node runs no app, and ghost says what to do.
	err = servesApp("test", "", "demo")
	if err == nil || !strings.Contains(err.Error(), "ghost enrol --host test") || len(configured) != 0 {
		t.Fatalf("a node with no settings: %v, configured %+v", err, configured)
	}

	// Confirmed, it gets a certificate for its address and serves it, and
	// takes its settings: the app, and its address as what it serves.
	err = enrol(dir, config, options, enrolOptions{fingerprint: node.Fingerprint(), names: "node.example.com"})
	if err != nil || !node.Enrolled() {
		t.Fatalf("enrol: %v", err)
	}
	want := settings.Node{Schema: 1, App: "demo", HTTPS: "127.0.0.1", Name: "node-a"}
	if len(configured) != 1 || !reflect.DeepEqual(configured[0], want) {
		t.Fatalf("settings applied: %+v", configured)
	}
	served, err := node.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	first := served.Leaf
	if len(first.IPAddresses) != 1 || !first.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) || len(first.DNSNames) != 1 || first.DNSNames[0] != "node.example.com" {
		t.Fatalf("certificate names: %v %v", first.IPAddresses, first.DNSNames)
	}
	// Status and deploys now verify the host in the usual way.
	err = showStatus(dir, config, options)
	if err != nil {
		t.Fatalf("status after enrolment: %v", err)
	}

	// Enrolling again renews it, keeping its names, with no fingerprint. The
	// same settings are not applied twice.
	err = enrol(dir, config, options, enrolOptions{})
	if err != nil || len(configured) != 1 {
		t.Fatalf("renew: %v, configured %+v", err, configured)
	}
	served, err = node.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if served.Leaf.Equal(first) || len(served.Leaf.DNSNames) != 1 || served.Leaf.DNSNames[0] != "node.example.com" {
		t.Fatalf("renewed certificate: same %v, names %v", served.Leaf.Equal(first), served.Leaf.DNSNames)
	}
	if *asked != 0 {
		t.Fatalf("asked for a passphrase %d times with the variable set and a plain deploy key", *asked)
	}

	// A deploy leaves a certificate in the first half of its life alone.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := newDeployClient(dir, config, "test", address, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.http.CloseIdleConnections()
	readStatus := func() deployStatus {
		t.Helper()
		client.http.CloseIdleConnections()
		var status deployStatus
		err := client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	fresh := served.Leaf
	_, err = client.renew(ctx, dir, config, "test", readStatus(), true)
	served, _ = node.GetCertificate(nil)
	if err != nil || !served.Leaf.Equal(fresh) {
		t.Fatalf("a deploy renewed a new certificate: %v", err)
	}

	// It renews one that is past half its life, keeping its names.
	secrets := filepath.Join(dir, "credentials")
	ca, _, err := loadHostCA(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var asks hostIdentity
	err = client.request(ctx, http.MethodGet, "/v1/identity", "", nil, &asks)
	if err != nil {
		t.Fatal(err)
	}
	request, err := parseRequest(asks.Request)
	if err != nil {
		t.Fatal(err)
	}
	age := func() *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "127.0.0.1"},
			NotBefore: time.Now().AddDate(0, 0, -300), NotAfter: time.Now().AddDate(0, 0, 65),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true, IPAddresses: fresh.IPAddresses, DNSNames: fresh.DNSNames,
		}, ca.certificate, request.PublicKey, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		err = node.Install(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if err != nil {
			t.Fatal(err)
		}
		served, _ := node.GetCertificate(nil)
		return served.Leaf
	}
	aged := age()
	status, err := client.renew(ctx, dir, config, "test", readStatus(), true)
	served, _ = node.GetCertificate(nil)
	if err != nil || served.Leaf.Equal(aged) || time.Until(served.Leaf.NotAfter) < (nodeCertificateDays-1)*24*time.Hour ||
		len(served.Leaf.DNSNames) != 1 || served.Leaf.DNSNames[0] != "node.example.com" || len(served.Leaf.IPAddresses) != 1 {
		t.Fatalf("a deploy did not renew an old certificate: %v, expires %s, names %v %v", err, served.Leaf.NotAfter, served.Leaf.DNSNames, served.Leaf.IPAddresses)
	}
	if status.Nonce == "" || status.App != "demo" || !client.peer.Equal(served.Leaf) {
		t.Fatalf("status after a renewal: %+v", status)
	}

	// Without the host CA's passphrase the deploy carries on, with a
	// one-time value to sign for, and asks only once.
	aged = age()
	delete(renewalCAs, secrets)
	t.Setenv(hostCAKey.variable, "")
	for range 2 {
		status, err = client.renew(ctx, dir, config, "test", readStatus(), true)
		served, _ = node.GetCertificate(nil)
		if err != nil || !served.Leaf.Equal(aged) || status.Nonce == "" {
			t.Fatalf("a deploy with no host CA passphrase: %v, nonce %q", err, status.Nonce)
		}
	}
	if *asked != 0 {
		t.Fatalf("asked for a passphrase %d times", *asked)
	}

	// A background service is signed from its own folder, as it was built,
	// and deployed beside the app.
	serviceDir := filepath.Join(dir, "agent")
	err = os.MkdirAll(filepath.Join(serviceDir, "bin"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(serviceDir, "bin", "app"), []byte("not a Go binary"))
	service := appConfig{Schema: 1, Name: "agent", Kind: kindService, Binary: "bin/app", DefaultHost: "test",
		Secrets: filepath.Join(dir, "credentials"), Hosts: config.Hosts}
	err = enrol(serviceDir, service, options, enrolOptions{})
	if err == nil || !strings.Contains(err.Error(), "background service") {
		t.Fatalf("enrol from a service folder: %v", err)
	}
	err = deploy(serviceDir, service, options)
	if err != nil {
		t.Fatalf("deploy a service: %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(serviceDir, "bin", "manifest.json"))
	if err != nil || !strings.Contains(string(manifest), `"kind": "service"`) {
		t.Fatalf("service manifest: %v %s", err, manifest)
	}
	if len(agent.started) != 1 {
		t.Fatalf("service activations: %q", agent.started)
	}
	status = readStatus()
	if status.Services["agent"] != agent.started[0] {
		t.Fatalf("the app's status does not name the service: %+v", status.Services)
	}
	err = showStatus(serviceDir, service, options)
	if err != nil {
		t.Fatalf("service status: %v", err)
	}
	// The app's folder cannot remove it, and its own can.
	err = removeService(dir, config, options)
	if err == nil || agent.stopped {
		t.Fatalf("remove from the app's folder: %v", err)
	}
	err = removeService(serviceDir, service, options)
	if err != nil || !agent.stopped {
		t.Fatalf("remove: %v", err)
	}
	if len(readStatus().Services) != 0 {
		t.Fatal("the service is still listed after its removal")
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

func (f *fakeService) Stop()            { f.stopped = true }
func (f *fakeService) Restarts() uint64 { return 0 }
func (f *fakeService) Logs() []string   { return nil }

func TestRenewalDue(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{NotBefore: start, NotAfter: start.AddDate(0, 0, 100)}
	if renewalDue(nil, start) || renewalDue(certificate, start.AddDate(0, 0, 49)) {
		t.Error("renewal due in the first half of a certificate's life")
	}
	if !renewalDue(certificate, start.AddDate(0, 0, 51)) || !renewalDue(certificate, start.AddDate(0, 0, 200)) {
		t.Error("renewal not due in the second half of a certificate's life")
	}
	if daysLeft(certificate, start.AddDate(0, 0, 90)) != 10 {
		t.Errorf("days left: %d", daysLeft(certificate, start.AddDate(0, 0, 90)))
	}
}

func TestClientExpiryWarning(t *testing.T) {
	expires := time.Date(2028, 11, 30, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{NotAfter: expires}
	warning := clientExpiryWarning("ingress", certificate, expires.AddDate(0, 0, -clientWarningDays-1))
	if warning != "" {
		t.Errorf("warned early: %s", warning)
	}
	warning = clientExpiryWarning("ingress", certificate, expires.AddDate(0, 0, -45))
	if !strings.Contains(warning, "the ingress client certificate expires in 45 days, on 30 November 2028") {
		t.Errorf("warning before expiry: %s", warning)
	}
	warning = clientExpiryWarning("ingress", certificate, expires.AddDate(0, 0, 3))
	if !strings.Contains(warning, "expired on 30 November 2028") {
		t.Errorf("warning after expiry: %s", warning)
	}
}
