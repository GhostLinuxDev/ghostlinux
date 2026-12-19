package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/testenv"
)

// ghost init keeps a log once it has made the folder an app's, and none in a
// folder it refuses.
func TestInitKeepsLog(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var log outputlog.Log
	err := run([]string{"init"}, &log)
	log.Stop()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "build", "log", "ghost-init.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Created "+config.FileName) {
		t.Errorf("the log is %q", data)
	}

	err = run([]string{"init"}, &log)
	log.Stop()
	if err == nil {
		t.Fatal("ghost init ran twice in one folder")
	}
	data, err = os.ReadFile(filepath.Join(dir, "build", "log", "ghost-init.log"))
	if err != nil || !strings.Contains(string(data), "Created "+config.FileName) {
		t.Errorf("a failed ghost init replaced the log: %q, %v", data, err)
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

func (f *fakeService) Logs() []string { return nil }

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

func served(t *testing.T, node *identity.Node) *x509.Certificate {
	t.Helper()
	certificate, err := node.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return certificate.Leaf
}

func mustEnvelope(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	envelope, _, err := keylist.Read(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// readUpload reads a multipart upload and returns its fields, appending their names to order if given.
func readUpload(t *testing.T, contentType string, body io.Reader, order *[]string) map[string]string {
	t.Helper()
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	parts := multipart.NewReader(body, params["boundary"])
	for {
		part, err := parts.NextPart()
		if err == io.EOF {
			return fields
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		fields[part.FormName()] = string(data)
		if order != nil {
			*order = append(*order, part.FormName())
		}
	}
}

// bzImage returns a file that passes for a kernel, with content.
func bzImage(content string) []byte {
	data := make([]byte, 0x400)
	data[0x1fe], data[0x1ff] = 0x55, 0xaa
	copy(data[0x202:], "HdrS")
	return append(data, content...)
}

// buildRelease stands for make release-hashes in the checkout at root: it
// writes the files in builtFiles as the release's build, and counts its runs.
func buildRelease(root string, runs *int) func() error {
	return func() error {
		*runs++
		return githubtest.WriteBuild(filepath.Join(root, "output"), builtFiles)
	}
}

// releaseCheckout makes a Git checkout at signed tag r2026.12.2, with v0.1.0
// before it, and the operator's secrets beside it. Its origin is itself, so
// each commit to main is on origin's main too. Commits are signed, so
// nothing is asked about them, and a question fails.
func releaseCheckout(t *testing.T) (root, secrets string) {
	t.Helper()
	dir := t.TempDir()
	root, secrets = filepath.Join(dir, "ghostlinux"), filepath.Join(dir, "secrets")
	err := os.MkdirAll(filepath.Join(secrets, "deploy"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(secrets, "deploy", "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	giveKeyList(t, secrets)
	err = os.MkdirAll(root, 0755)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(name, "Test")
	}
	for _, name := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(name, "test@example.com")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
		}
	}
	writeText(t, filepath.Join(root, "go.mod"), "module "+repo.Ghost+"\n")
	writeText(t, filepath.Join(root, ".gitignore"), "output/\n")
	signingKey := filepath.Join(dir, "signing")
	output, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", signingKey).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, output)
	}
	public, err := os.ReadFile(signingKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	writeText(t, allowed, "test@example.com "+string(public))
	originalAskLine := passphrase.AskLine
	t.Cleanup(func() { passphrase.AskLine = originalAskLine })
	passphrase.AskLine = func(string) (string, error) { return "", passphrase.ErrNoTerminal }

	git("init", "--quiet", "--initial-branch=main")
	git("remote", "add", "origin", root)
	git("config", "gpg.format", "ssh")
	git("config", "user.signingKey", signingKey)
	git("config", "gpg.ssh.allowedSignersFile", allowed)
	git("config", "commit.gpgSign", "true")
	git("add", ".")
	git("commit", "--quiet", "-m", "first")
	git("tag", "v0.1.0")
	writeText(t, filepath.Join(root, "README.md"), "GoHost\n")
	git("add", ".")
	git("commit", "--quiet", "-m", "second")
	git("tag", "-s", "-m", "Release 2026.12.2", "r2026.12.2")
	return root, secrets
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	err := os.WriteFile(path, []byte(text), 0644)
	if err != nil {
		t.Fatal(err)
	}
}

var builtFiles = map[string][]byte{
	"bzImage":                []byte("kernel"),
	"initramfs-node.cpio.gz": []byte("initramfs"),
	"gohost-linux-7.3.8.img": []byte("image"),
	"ghost-linux-amd64":      []byte("ghost"),
}

func channelAt(t *testing.T, hub *githubtest.GitHub, keyring *keys.Keyring, channel string) *release.Channel {
	t.Helper()
	data, ok := hub.Releases[github.ChannelsRelease][channel+".json"]
	if !ok {
		t.Fatalf("no %s.json was published", channel)
	}
	opened, err := release.OpenChannel(data, keyring)
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

func slicesOf(files map[string][]byte) []string {
	var names []string
	for name := range files {
		names = append(names, name)
	}
	return names
}

// rootAnswers gives the signing root's passphrase from the environment, as
// make check-deploy would, and a new root's at the prompt, twice.
func rootAnswers(t *testing.T, signing, made string) {
	t.Helper()
	answers(t, made, made)
	t.Setenv(rootkey.Passphrase.Variable, signing)
}

func signedList(t *testing.T, secrets string) (keys.Envelope, *keys.List) {
	t.Helper()
	data, err := os.ReadFile(keylist.Path(secrets))
	if err != nil {
		t.Fatal(err)
	}
	var envelope keys.Envelope
	err = json.Unmarshal(data, &envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, list, err := keylist.Read(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return envelope, list
}

func mustOwnList(t *testing.T, secrets string) *keys.List {
	t.Helper()
	_, list, err := keylist.Read(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// giveKeyList writes the operator's key list in secrets, as ghost root new
// would: a new root, and the deploy key in secrets with the deploy scopes.
// It returns the list's envelope, which an image would carry.
func giveKeyList(t *testing.T, secrets string) keys.Envelope {
	t.Helper()
	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := signing.Load(secrets)
	if err != nil {
		t.Fatal(err)
	}
	list := keys.List{Name: keylist.Name, Version: 1, Keys: []keys.Entry{
		{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}},
		{Key: keys.Ed25519Signer(deploy).Public(), Label: "deploy", Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, root)
	if err != nil {
		t.Fatal(err)
	}
	err = keylist.Write(secrets, envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// bakedKeyring returns the keyring of a node whose image carried envelope:
// it holds the list and its roots, as GoHost takes them at boot.
func bakedKeyring(t *testing.T, envelope keys.Envelope) *keys.Keyring {
	t.Helper()
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

// nodeCertificate returns a certificate for a new node key with names,
// signed by the deploy key, as ghost enrol gives a node.
func nodeCertificate(t *testing.T, deploy ed25519.PrivateKey, names ...string) tls.Certificate {
	t.Helper()
	request, key := nodeRequest(t)
	_, certificate, err := nodecert.Issuer{Key: deploy}.Issue(request, names)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{certificate.Raw}, PrivateKey: key, Leaf: certificate}
}

// noUpdates stands for the update client every GoHost this ghost works with
// has, for a fake node with no updates to report.
func noUpdates() any {
	return map[string]any{}
}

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

func TestMain(m *testing.M) {
	// The real round count takes a noticeable time on every open, and the
	// fake nodes activate and take a knock at once. They restart at once
	// too, but ghost knows a restart by an uptime shorter than the time since
	// it asked, which a node must be down for longer than a TLS handshake
	// takes to show, so they pause a little first.
	passphrase.Rounds = 1000
	nodeclient.ActivationPoll = time.Millisecond
	unlockWait = time.Millisecond
	hostapi.RestartDelay = 50 * time.Millisecond
	// No test asks for a passphrase on the operator's terminal, reaches a
	// host but a fake node on this machine, or fetches from GitHub.
	passphrase.Ask = func(string) (string, error) { return "", passphrase.ErrNoTerminal }
	dial := nodeclient.Dial
	nodeclient.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("a test dialled %s %s: tests reach only fake nodes on this machine", network, address)
		}
		return dial(ctx, network, address)
	}
	projectReleases = githubtest.New()
	testenv.Main(m)
}

// answers replaces the passphrase prompt with replies given in turn, and
// returns a count of the times ghost asked.
func answers(t *testing.T, replies ...string) *int {
	t.Helper()
	asked := new(int)
	original := passphrase.Ask
	passphrase.Ask = func(string) (string, error) {
		if *asked >= len(replies) {
			return "", passphrase.ErrNoTerminal
		}
		*asked++
		return replies[*asked-1], nil
	}
	t.Cleanup(func() { passphrase.Ask = original })
	t.Setenv(signing.Passphrase.Variable, "")
	return asked
}

// testNode is a new node served over a pipe, with a fake background
// service, that the app demo in dir has enrolled as the host test.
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
	err := os.MkdirAll(filepath.Join(credentials, "deploy"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(credentials, "deploy", "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "store")
	err = os.MkdirAll(filepath.Join(store, "releases"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	agent := &fakeService{}
	keyring := bakedKeyring(t, giveKeyList(t, credentials))
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates, Relaxed: func() bool { return true },
		Configure: func(settings.Node) error { return nil },
		// The app's releases start at once and stay healthy.
		Activate: func(_, _ string, _ time.Duration, _ hostapi.Signer, persist func() error) error { return persist() },
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
			New: func(string, string) hostapi.Service { return agent }}}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(serverTLS, keyring.Client)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	t.Cleanup(func() { server.Close() })
	originalDial := nodeclient.Dial
	nodeclient.Dial = pipes.dial
	t.Cleanup(func() { nodeclient.Dial = originalDial })

	app := config.App{Name: "demo", Secrets: credentials,
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	answers(t)
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}
	return &testNode{dir: dir, app: app, options: options, agent: agent}
}

// serviceFolder makes the folder of a background service named agent, whose
// make target copies a test executable into bin, and returns it and the
// service's config.
func serviceFolder(t *testing.T, secrets string, targets map[string]config.Host) (string, config.App) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	err := os.MkdirAll(dir, 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, "agent.elf"), testExecutable(t, false, "agent"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, makefileName), []byte("ghost-build:\n\tmkdir -p bin\n\tcp agent.elf bin/app\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	return dir, config.App{Schema: 1, Name: "agent", Kind: config.KindService, Secrets: secrets, Hosts: targets}
}

// operatorSecrets runs the test outside any app, so that ghost root and
// ghost keys use the operator's secrets folder, and returns that folder,
// which holds a deploy key.
func operatorSecrets(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	secrets := filepath.Join(config, "ghost")
	_, err := signing.Generate(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return secrets
}
