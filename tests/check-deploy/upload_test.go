package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// pipeListener serves one in-memory connection, so the test needs no port.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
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
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "unix"} }

func TestCutUploadIsRejected(t *testing.T) {
	root, release := t.TempDir(), t.TempDir()
	releases := filepath.Join(root, "releases")
	err := os.Mkdir(releases, 0755)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app", "manifest.json", "manifest.sig"} {
		err = os.WriteFile(filepath.Join(release, name), []byte(strings.Repeat(name, 1000)), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	body, contentType, err := releaseBody(release)
	if err != nil {
		t.Fatal(err)
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	listener := &pipeListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
	ring, err := keys.NewKeyring([]ed25519.PublicKey{public}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &deploy.Server{Store: deploy.Store{Root: root, App: "demo", Keyring: ring}}
	server := &http.Server{Handler: store.Handler()}
	// A session ticket would block the pipe, which has no buffer.
	config := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: private}},
		SessionTicketsDisabled: true,
	}
	go server.Serve(tls.NewListener(listener, config))
	defer server.Close()

	local, remote := net.Pipe()
	listener.conns <- remote
	conn := tls.Client(local, &tls.Config{InsecureSkipVerify: true})
	defer conn.Close()
	replies, err := sendHalf(conn, "host", strings.Repeat("a", 64), contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	err = cutUpload(conn, replies)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(releases)
	if err != nil || len(entries) != 0 {
		t.Fatalf("releases after a cut upload: %v, %v", entries, err)
	}
}
