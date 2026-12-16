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

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestGiveKeyList gives a node that trusts only a deploy key the
// operator's roots and key list with ghost enrol, and a newer version of the
// list with a deploy.
func TestGiveKeyList(t *testing.T) {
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
	err = os.WriteFile(signing.Path(secrets), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(signing.Path(secrets)+".pub", []byte(keys.Ed25519Key(public).String()+"\n"), 0644)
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
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates,
		Configure: func(settings.Node) error { return nil },
		Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
			New: func(string, string) hostapi.Service { return &fakeService{} }}}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(serverTLS, keyring.Client)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial := nodeclient.Dial
	nodeclient.Dial = pipes.dial
	t.Cleanup(func() { nodeclient.Dial = originalDial })

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", Name: "node-a"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}

	// With no key list, ghost cannot sign the node's certificate.
	answers(t)
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err == nil || node.Enrolled() {
		t.Fatalf("enrolled with no key list: %v", err)
	}

	// The operator makes a root, and enrol gives the node the list and a
	// certificate from the deploy key.
	rootAnswers(t, "", "root passphrase")
	err = makeRoot(secrets, "root", &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatalf("enrol with the key list: %v", err)
	}
	if keyring.Versions()["operator"] != 1 || !deploykey.SignedBy(served(t, node), public) {
		t.Fatalf("after enrol: lists %v, signed by the deploy key %v", keyring.Versions(), deploykey.SignedBy(served(t, node), public))
	}
	stored, err := os.ReadFile(filepath.Join(store, "keys.json"))
	if err != nil || len(stored) == 0 {
		t.Fatalf("the node did not store its key list: %v", err)
	}

	err = runStatus(dir, app, options)
	if err != nil {
		t.Fatalf("status: %v", err)
	}

	// The root adds a key, and a deploy's status check passes it on.
	t.Setenv(rootkey.Passphrase.Variable, "root passphrase")
	ci := keys.Ed25519Key(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	err = addKey(secrets, ci.String(), keysOptions{label: "ci", scopes: "deploy", apps: "demo"}, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := nodeclient.New(app, "test", "127.0.0.1:44678", false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var status nodeclient.Status
	err = client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil || status.KeyLists["operator"] != 1 {
		t.Fatalf("status: %v, %v", status.KeyLists, err)
	}
	client.UpdateKeyList(ctx, app.Secrets, "test", status, true)
	if keyring.Versions()["operator"] != 2 || keyring.Allows(ci, keys.ScopeDeploy, "demo") != nil {
		t.Fatalf("the node did not take version 2: %v", keyring.Versions())
	}

	// A node holding the list takes no roots again.
	_, err = client.PutKeyList(ctx, nodeclient.KeyListRequest{List: mustEnvelope(t, secrets), Roots: []keys.PublicKey{ci}, Scopes: keys.OperatorScopes})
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
	envelope, _, err := keylist.Read(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}
