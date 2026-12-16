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
	"io"
	"mime"
	"mime/multipart"
	"net"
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
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/outputlog"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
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

// statusFixture is a healthy node running the local build, as ghost status
// sees it.
func statusFixture() statusView {
	checked := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	var restarts uint64
	status := nodeclient.Status{App: "web", Current: strings.Repeat("a", 64), Previous: strings.Repeat("b", 64), Restarts: &restarts,
		GoHost: strings.Repeat("c", 64), Kernel: strings.Repeat("d", 64), KernelRelease: "7.3.8",
		Updates: &nodeclient.Updates{Channel: "stable", Window: "sat 03:00", Running: "2026.12.5", Newest: "2026.12.6", Staged: "2026.12.6", LastCheck: &checked, LastSuccess: &checked},
		Disk:    &nodeclient.DiskSpace{Size: 100 << 20, Free: 90 << 20}}
	status.Activation.State = "active"
	status.Activation.HealthPath = "/health"
	return statusView{host: "production", address: "203.0.113.10:44678", status: status, local: strings.Repeat("a", 64), now: checked}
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

// releaseCheckout makes a Git checkout at tag r2026.12.2, with v0.1.0 before
// it, and the operator's secrets beside it.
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
	git("init", "--quiet")
	git("add", ".")
	git("commit", "--quiet", "-m", "first")
	git("tag", "v0.1.0")
	writeText(t, filepath.Join(root, "README.md"), "GoHost\n")
	git("add", ".")
	git("commit", "--quiet", "-m", "second")
	git("tag", "r2026.12.2")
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

func init() {
	// The real round count takes a noticeable time on every open.
	passphrase.Rounds = 1000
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
