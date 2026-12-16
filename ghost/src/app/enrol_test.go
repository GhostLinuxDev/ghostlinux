package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/binary"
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

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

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
	keyring := bakedKeyring(t, giveKeyList(t, filepath.Join(dir, "credentials")))
	// The test enrols the node more often than a key may in a minute.
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates, Relaxed: func() bool { return true },
		Configure: func(node settings.Node) error {
			configured = append(configured, node)
			return nil
		},
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
			New: func(string, string) hostapi.Service { return agent }}}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(serverTLS, keyring.Client)
	listener := tls.NewListener(pipes, serverTLS)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(listener)
	defer server.Close()
	originalDial := nodeclient.Dial
	nodeclient.Dial = pipes.dial
	t.Cleanup(func() { nodeclient.Dial = originalDial })
	const address = "127.0.0.1:44678"

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: address, Name: "node-a"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	asked := answers(t)

	// A host that cannot be verified is not enrolled on a wrong fingerprint,
	// and with no terminal it needs one.
	// A host is enrolled one at a time, so it must be named.
	err = runEnrol(dir, app, hosts.Options{Timeout: 10 * time.Second}, enrolOptions{fingerprint: node.Fingerprint()})
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("enrol with no host named: %v", err)
	}
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: "SHA256:someone else"})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled a host presenting another key: %v", err)
	}
	originalAskLine := passphrase.AskLine
	t.Cleanup(func() { passphrase.AskLine = originalAskLine })
	passphrase.AskLine = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	err = runEnrol(dir, app, options, enrolOptions{})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled without a confirmed fingerprint: %v", err)
	}
	passphrase.AskLine = func(string) (string, error) { return "no", nil }
	err = runEnrol(dir, app, options, enrolOptions{})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled after the fingerprint was refused: %v", err)
	}

	// Until it is enrolled the node runs no app, and ghost says what to do.
	err = nodeclient.ServesApp("test", "", "demo")
	if err == nil || !strings.Contains(err.Error(), "ghost enrol --host test") || len(configured) != 0 {
		t.Fatalf("a node with no settings: %v, configured %+v", err, configured)
	}

	// Confirmed, it gets a certificate for its address and serves it, and
	// takes its settings: the app, and its address as what it serves.
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint(), names: "node.example.com"})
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
	err = runStatus(dir, app, options)
	if err != nil {
		t.Fatalf("status after enrolment: %v", err)
	}

	// Enrolling again renews it, keeping its names, with no fingerprint. The
	// same settings are not applied twice.
	err = runEnrol(dir, app, options, enrolOptions{})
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

	// --rekey is only for a host already enrolled, and takes no code.
	err = runEnrol(dir, app, options, enrolOptions{rekey: true, fingerprint: node.Fingerprint()})
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("rekey with a fingerprint: %v", err)
	}
	// Rekeyed, the node switches to a new key with a certificate for it,
	// keeping its names, and the old key is gone.
	oldKey := node.Fingerprint()
	err = runEnrol(dir, app, options, enrolOptions{rekey: true})
	if err != nil {
		t.Fatalf("rekey: %v", err)
	}
	served, err = node.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if node.Fingerprint() == oldKey || identity.Fingerprint(served.Leaf.PublicKey) != node.Fingerprint() ||
		len(served.Leaf.DNSNames) != 1 || served.Leaf.DNSNames[0] != "node.example.com" || len(configured) != 1 {
		t.Fatalf("after a rekey: key %s was %s, names %v, configured %d", node.Fingerprint(), oldKey, served.Leaf.DNSNames, len(configured))
	}
	err = runStatus(dir, app, options)
	if err != nil {
		t.Fatalf("status after a rekey: %v", err)
	}

	// A deploy leaves a certificate in the first half of its life alone.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := nodeclient.New(app, "test", address, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	readStatus := func() nodeclient.Status {
		t.Helper()
		client.Close()
		var status nodeclient.Status
		err := client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	fresh := served.Leaf
	_, err = nodecert.Renew(ctx, client, app, "test", readStatus(), true)
	served, _ = node.GetCertificate(nil)
	if err != nil || !served.Leaf.Equal(fresh) {
		t.Fatalf("a deploy renewed a new certificate: %v", err)
	}

	// It renews one that is past half its life, keeping its names.
	var asks nodecert.Identity
	err = client.Request(ctx, http.MethodGet, "/v1/identity", "", nil, &asks)
	if err != nil {
		t.Fatal(err)
	}
	request, err := nodecert.ParseRequest(asks.Request)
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
		}, nodecert.IssuerCertificate(public), request.PublicKey, private)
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
	status, err := nodecert.Renew(ctx, client, app, "test", readStatus(), true)
	served, _ = node.GetCertificate(nil)
	if err != nil || served.Leaf.Equal(aged) || time.Until(served.Leaf.NotAfter) < (nodecert.Days-1)*24*time.Hour ||
		len(served.Leaf.DNSNames) != 1 || served.Leaf.DNSNames[0] != "node.example.com" || len(served.Leaf.IPAddresses) != 1 {
		t.Fatalf("a deploy did not renew an old certificate: %v, expires %s, names %v %v", err, served.Leaf.NotAfter, served.Leaf.DNSNames, served.Leaf.IPAddresses)
	}
	if status.Nonce == "" || status.App != "demo" || !client.Peer.Equal(served.Leaf) {
		t.Fatalf("status after a renewal: %+v", status)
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
	// A service is built by make, as an app is, and need not be Go.
	write(filepath.Join(serviceDir, "agent.elf"), testExecutable(t, false, "agent"))
	write(filepath.Join(serviceDir, makefileName), []byte("ghost-build:\n\tmkdir -p bin\n\tcp agent.elf bin/app\n"))
	service := config.App{Schema: 1, Name: "agent", Kind: config.KindService,
		Secrets: filepath.Join(dir, "credentials"), Hosts: app.Hosts}
	err = runEnrol(serviceDir, service, options, enrolOptions{})
	if err == nil || !strings.Contains(err.Error(), "background service") {
		t.Fatalf("enrol from a service folder: %v", err)
	}
	err = runDeploy(serviceDir, service, options, deployOptions{})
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
	err = runStatus(serviceDir, service, options)
	if err != nil {
		t.Fatalf("service status: %v", err)
	}
	// The app's folder cannot remove it, and its own can.
	err = runRemove(app, options)
	if err == nil || agent.stopped {
		t.Fatalf("remove from the app's folder: %v", err)
	}
	// It never removes a service from every host.
	every := options
	every.Host = ""
	err = runRemove(service, every)
	if exit.Code(err) != exit.CodeUsage || agent.stopped {
		t.Fatalf("remove with no host named: %v", err)
	}
	err = runRemove(service, options)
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

// testExecutable returns the header of an x86-64 Linux executable, with a
// loader when dynamic is true, followed by tag so that each differs.
func testExecutable(t *testing.T, dynamic bool, tag string) []byte {
	t.Helper()
	header := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Ehsize: 64, Phentsize: 56, Shentsize: 64,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var progs []elf.Prog64
	if dynamic {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 64 + 56, Filesz: 1, Memsz: 1})
		header.Phoff, header.Phnum = 64, 1
	}
	var out bytes.Buffer
	err := binary.Write(&out, binary.LittleEndian, header)
	if err != nil {
		t.Fatal(err)
	}
	for _, prog := range progs {
		err = binary.Write(&out, binary.LittleEndian, prog)
		if err != nil {
			t.Fatal(err)
		}
	}
	out.WriteString(tag)
	return out.Bytes()
}
