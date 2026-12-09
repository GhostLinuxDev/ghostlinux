package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hostapi "github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestMoveNodeToKeyList takes a node as today's are, enrolled under the
// host CA and trusting its image's deploy key, and moves it to the
// operator's key list with a second ghost enrol.
func TestMoveNodeToKeyList(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "credentials")
	err := os.MkdirAll(filepath.Join(secrets, "deploy"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(deployKeyPath(secrets), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(deployKeyPath(secrets)+".pub", []byte(keys.Ed25519Key(public).String()+"\n"), 0644)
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
	keyring, err := keys.NewKeyring([]ed25519.PublicKey{public}, nil, func(data []byte) error {
		return hostapi.WriteFileSynced(store, "keys.json", data)
	})
	if err != nil {
		t.Fatal(err)
	}
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node,
		Configure: func(settings.Node) error { return nil },
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
			New: func(string) hostapi.Service { return &fakeService{} }}}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(serverTLS, keyring.Client)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial := dialHost
	dialHost = pipes.dial
	t.Cleanup(func() { dialHost = originalDial })

	config := appConfig{Name: "demo", DefaultHost: "test", Secrets: "credentials",
		Hosts: map[string]deployHost{"test": {Address: "127.0.0.1:44678", Name: "node-a"}}}
	options := deployOptions{timeout: 10 * time.Second, asJSON: true}
	t.Setenv(hostCAKey.variable, "ca passphrase")
	answers(t)

	// Today: the host CA signs the node's certificate.
	err = enrol(dir, config, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil || keyring.HasRoots() {
		t.Fatalf("enrol under the host CA: %v", err)
	}
	if signedByKey(served(t, node), public) {
		t.Fatal("the deploy key signed the certificate before there was a key list")
	}

	// The operator makes a root, and the next enrol gives the node the list
	// and a certificate from the deploy key. Until then ghost still reaches
	// it through the host CA.
	rootAnswers(t, "", "root passphrase")
	err = makeRoot(secrets, "root", &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	err = showStatus(dir, config, options)
	if err != nil {
		t.Fatalf("a node under the host CA, once there is a key list: %v", err)
	}
	err = enrol(dir, config, options, enrolOptions{})
	if err != nil {
		t.Fatalf("enrol with the key list: %v", err)
	}
	if keyring.Versions()["operator"] != 1 || !signedByKey(served(t, node), public) {
		t.Fatalf("after enrol: lists %v, signed by the deploy key %v", keyring.Versions(), signedByKey(served(t, node), public))
	}
	stored, err := os.ReadFile(filepath.Join(store, "keys.json"))
	if err != nil || len(stored) == 0 {
		t.Fatalf("the node did not store its key list: %v", err)
	}

	// Without the host CA, ghost still reaches the node.
	err = os.Remove(filepath.Join(secrets, "deploy", "host-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	err = showStatus(dir, config, options)
	if err != nil {
		t.Fatalf("status without the host CA: %v", err)
	}

	// The root adds a key, and a deploy's status check passes it on.
	t.Setenv(rootKey.variable, "root passphrase")
	ci := keys.Ed25519Key(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	err = addKey(secrets, ci.String(), keyOptions{label: "ci", scopes: "deploy", apps: "demo"}, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newDeployClient(dir, config, "test", "127.0.0.1:44678", false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var status deployStatus
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil || status.KeyLists["operator"] != 1 {
		t.Fatalf("status: %v, %v", status.KeyLists, err)
	}
	client.updateKeyList(ctx, dir, config, "test", status, true)
	if keyring.Versions()["operator"] != 2 || keyring.Allows(ci, keys.ScopeDeploy, "demo") != nil {
		t.Fatalf("the node did not take version 2: %v", keyring.Versions())
	}

	// A node holding the list takes no roots again.
	_, err = client.putKeyList(ctx, keyListRequest{List: mustEnvelope(t, secrets), Roots: []keys.PublicKey{ci}, Scopes: keys.OperatorScopes})
	if err == nil {
		t.Fatal("the node took roots twice")
	}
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
	envelope, _, err := readKeyListFile(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}
