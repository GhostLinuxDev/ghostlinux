package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// TestClaimEnrol claims a node from an image with no roots, with the code on
// its console, and enrols it.
func TestClaimEnrol(t *testing.T) {
	iterations := claim.Iterations
	claim.Iterations = 1
	t.Cleanup(func() { claim.Iterations = iterations })
	dir := t.TempDir()
	secrets := filepath.Join(dir, "credentials")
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

	// The node holds no roots, and shows its code on the console.
	store := filepath.Join(dir, "store")
	err = os.MkdirAll(filepath.Join(store, "releases"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var console []string
	var configured []settings.Node
	api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates,
		Configure: func(node settings.Node) error {
			configured = append(configured, node)
			return nil
		}}
	api.Claim, err = hostapi.NewClaim(node.Fingerprint(), func(code string) { console = append(console, code) })
	if err != nil {
		t.Fatal(err)
	}
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireAllowedClient(serverTLS, api.AllowClient)
	server := &http.Server{Handler: api.Handler()}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial := nodeclient.Dial
	nodeclient.Dial = pipes.dial
	t.Cleanup(func() { nodeclient.Dial = originalDial })
	originalAskLine := passphrase.AskLine
	t.Cleanup(func() { passphrase.AskLine = originalAskLine })
	passphrase.AskLine = func(string) (string, error) {
		t.Fatal("ghost asked to compare fingerprints when claiming with a code")
		return "", nil
	}

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", Name: "node-a"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}

	// Without a code, ghost says the node waits for one.
	err = runEnrol(dir, app, options, enrolOptions{})
	if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "--code") || keyring.HasRoots() {
		t.Fatalf("enrol an unclaimed node without a code: %v", err)
	}
	err = runEnrol(dir, app, options, enrolOptions{code: "7KQ2M-X9D4P"})
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("enrol with the secret alone: %v", err)
	}
	// A code whose check is not of the key ghost reached, as when something
	// poses as the node, is not used: ghost sends no claim.
	code := console[0]
	last := code[len(code)-1:]
	other := "0"
	if last == "0" {
		other = "1"
	}
	err = runEnrol(dir, app, options, enrolOptions{code: code[:len(code)-1] + other})
	if err == nil || !strings.Contains(err.Error(), "Nothing was sent") || keyring.HasRoots() {
		t.Fatalf("enrol with a check of another key: %v", err)
	}

	err = runEnrol(dir, app, options, enrolOptions{code: strings.ToLower(code)})
	if err != nil || !keyring.HasRoots() || !node.Enrolled() || len(configured) != 1 || configured[0].App != "demo" {
		t.Fatalf("claim and enrol with the code: %v, configured %+v", err, configured)
	}
	if keyring.Versions()[keylist.Name] != 1 {
		t.Fatalf("the node holds %v", keyring.Versions())
	}
	// Claimed, the node takes the operator's key alone, and ghost verifies it
	// as any enrolled node.
	err = runStatus(dir, app, options)
	if err != nil {
		t.Fatalf("status after claiming: %v", err)
	}
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if api.AllowClient(stranger.Public().(ed25519.PublicKey)) == nil {
		t.Fatal("a claimed node took a client in no list")
	}
}
