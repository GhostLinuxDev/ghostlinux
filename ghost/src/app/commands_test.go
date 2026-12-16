package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/github/githubtest"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/repo"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/systemrelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/update"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

func TestFindAppUsesGhostConfig(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	nested := filepath.Join(app, "src", "server")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.Find(nested); err == nil {
		t.Error("expected an error before secrets/ghost.json exists")
	}
	_, makefile, err := initialize(app, false)
	if err != nil || !makefile || !config.Exists(filepath.Join(app, makefileName)) {
		t.Fatalf("initialize: makefile %t, %v", makefile, err)
	}
	dir, appConfig, err := config.Find(nested)
	if err != nil || dir != app || appConfig.Name != "app" {
		t.Errorf("config.Find = %q, %+v, %v; want %q", dir, appConfig, err, app)
	}
	if info, err := os.Stat(filepath.Join(app, "secrets", "ghost.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("ghost.json: %v, %v", info, err)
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

// A helper is deployed as a service is: to a store of its own, with no
// config and none of the node's settings.
func TestHelperIsBackground(t *testing.T) {
	helper := config.App{Name: "git", Kind: config.KindHelper}
	if !helper.Background() || helper.What() != "helper" {
		t.Fatalf("helper: background %t, %q", helper.Background(), helper.What())
	}
	app := config.App{Name: "demo", Helpers: []string{"git"}}
	if app.Background() {
		t.Fatal("an app that lists helpers is still the node's app")
	}
	app, err := appbuild.WithHealth(helper)
	if err != nil || app.Health.Path != "" || app.Health.Timeout == "" {
		t.Fatalf("a helper's health: %+v, %v", app.Health, err)
	}
	err = runEnrol("", helper, hosts.Options{}, enrolOptions{})
	if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "git is a helper") {
		t.Fatalf("enrol from a helper's folder: %v", err)
	}
}

// A node sends its events where gohost.env says, with its key, unless its
// host entry names another log URL. A manual host, such as a local one, takes
// no log URL from gohost.env.
func TestNodeSettingsTakeTheLogFromGohostEnv(t *testing.T) {
	secrets := t.TempDir()
	gohost := map[string]string{"LOGD_URL": "https://logs.example.com", "LOGD_KEY": "shop-key"}
	tests := []struct {
		name     string
		target   config.Host
		gohost   map[string]string
		url, key string
	}{
		{"from gohost.env", config.Host{Address: "10.0.0.1:44678"}, gohost, "https://logs.example.com", "shop-key"},
		{"the host's own URL", config.Host{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, gohost, "https://10.0.2.110", "shop-key"},
		{"a manual host", config.Host{Address: "127.0.0.1:44678", Manual: true}, gohost, "", ""},
		{"no gohost.env", config.Host{Address: "10.0.0.1:44678"}, nil, "", ""},
		{"a URL and no key", config.Host{Address: "10.0.0.1:44678", LogURL: "https://10.0.2.110"}, nil, "https://10.0.2.110", ""},
	}
	for _, test := range tests {
		data, err := nodeSettings(secrets, "shop", test.target, test.gohost)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		path := filepath.Join(t.TempDir(), "node.json")
		err = os.WriteFile(path, data, 0600)
		if err != nil {
			t.Fatal(err)
		}
		node, err := settings.Load(path)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if node.LogURL != test.url || node.LogKey != test.key {
			t.Errorf("%s: the node sends to %q with key %q, want %q with %q", test.name, node.LogURL, node.LogKey, test.url, test.key)
		}
	}
}

// A host's private address reaches the node, and a bad one is refused before
// anything is sent.
func TestNodeSettingsHoldThePrivateAddress(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", Private: "10.131.0.7/16"}
	data, err := nodeSettings(secrets, "shop", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if node.Private != target.Private {
		t.Errorf("the node's private address is %q, want %q", node.Private, target.Private)
	}
	target.Private = "10.131.0.7"
	_, err = nodeSettings(secrets, "shop", target, nil)
	if err == nil {
		t.Error("a private address with no network size was accepted")
	}
}

// The hostnames a host redirects reach the node.
func TestNodeSettingsHoldTheRedirects(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectFrom: []string{"www.example.com"}}
	data, err := nodeSettings(secrets, "demo", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(node.RedirectFrom) != 1 || node.RedirectFrom[0] != "www.example.com" {
		t.Errorf("the node redirects %q", node.RedirectFrom)
	}
	if node.RedirectPort80 {
		t.Error("the node opens port 80 though its host did not ask")
	}
}

// A host that asks for port 80 redirects gets them.
func TestNodeSettingsHoldPort80(t *testing.T) {
	target := config.Host{Address: "203.0.113.10:44678", HTTPS: "example.com", RedirectPort80: true}
	data, err := nodeSettings(t.TempDir(), "demo", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !node.RedirectPort80 {
		t.Error("the node keeps port 80 closed though its host asked for redirects")
	}
}

// A host's update channel and window reach the node, and a bad one stops
// ghost enrol before it sends anything.
func TestNodeSettingsHoldTheUpdates(t *testing.T) {
	secrets := t.TempDir()
	target := config.Host{Address: "203.0.113.10:44678", UpdateChannel: "testing", UpdateWindow: "thu 02:00"}
	data, err := nodeSettings(secrets, "shop", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := settings.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if node.Channel() != "testing" || node.Window().String() != "thu 02:00" {
		t.Errorf("the node follows %s in %s", node.Channel(), node.Window())
	}
	target.UpdateChannel = "nightly"
	_, err = nodeSettings(secrets, "shop", target, nil)
	if err == nil {
		t.Error("an unknown channel was accepted")
	}
}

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

func TestDeployOverMTLS(t *testing.T) {
	// It opens a local listener, which a sandboxed test run refuses, so it
	// runs where one can be opened, as in CI.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot open a local listener: %v", err)
	}
	probe.Close()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	credentials := filepath.Join(dir, "credentials", "deploy")
	for _, path := range []string{bin, credentials} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	public, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(credentials, "key"), privateKey.Seed())
	giveKeyList(t, filepath.Dir(credentials))
	binary := []byte("test app")
	sum := sha256.Sum256(binary)
	hash := hex.EncodeToString(sum[:])
	manifest, err := json.Marshal(appbuild.Manifest{Schema: 1, App: "demo", SHA256: hash, Size: int64(len(binary))})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, manifest)
	write(filepath.Join(bin, "app"), binary)
	write(filepath.Join(bin, "manifest.json"), manifest)
	write(filepath.Join(bin, "manifest.sig"), signature)

	var uploaded, activated, rolledBack, configSent atomic.Bool
	// authorized reports whether a request carries an intent signed for this
	// host's one-time value, the release and an empty config.
	const nonce = "one-time value"
	authorized := func(r *http.Request, release string) bool {
		var request intent.Signed
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			return false
		}
		signed, err := request.Verify(public)
		return err == nil && configSent.Load() && reflect.DeepEqual(signed, intent.Intent{Schema: 1, App: "demo", Release: release,
			Config: intent.ConfigHash(nil), Nonce: nonce, HealthPath: "/health", HealthTimeout: "15s"})
	}
	var statusRequests atomic.Int32
	path := "/v1/releases/" + hash
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client identity", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/status":
			statusRequests.Add(1)
			status := nodeclient.Status{App: "demo", Current: "v1", Nonce: nonce, Updates: &nodeclient.Updates{}}
			if activated.Load() {
				status.Current = hash
				status.Selected = hash
				status.Previous = "v1"
				status.Activation.SHA256 = hash
				status.Activation.State = "active"
			}
			if rolledBack.Load() {
				status.Selected = "v1"
				status.Activation.SHA256 = "v1"
				status.Activation.State = "pending_restart"
			}
			json.NewEncoder(w).Encode(status)
		case "PUT /v1/config":
			// A service without a config sends an empty one.
			data, err := io.ReadAll(r.Body)
			if err != nil || len(data) != 0 {
				http.Error(w, "expected an empty config", http.StatusBadRequest)
				return
			}
			configSent.Store(true)
			io.WriteString(w, `{"pending":false}`)
		case "GET /v1/releases":
			io.WriteString(w, `{"releases":[]}`)
		case "PUT " + path:
			for _, file := range []struct {
				field string
				want  []byte
			}{{"app", binary}, {"manifest", manifest}, {"signature", signature}} {
				part, _, err := r.FormFile(file.field)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				data, err := io.ReadAll(part)
				part.Close()
				if err != nil || !bytes.Equal(data, file.want) {
					http.Error(w, "invalid "+file.field, http.StatusBadRequest)
					return
				}
			}
			uploaded.Store(true)
			w.WriteHeader(http.StatusCreated)
		case "POST " + path + "/activate":
			if !uploaded.Load() || !authorized(r, hash) {
				http.Error(w, "activation prerequisites missing", http.StatusBadRequest)
				return
			}
			activated.Store(true)
			w.WriteHeader(http.StatusAccepted)
		case "POST /v1/rollback":
			if !authorized(r, "v1") {
				http.Error(w, "invalid rollback target", http.StatusBadRequest)
				return
			}
			rolledBack.Store(true)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{nodeCertificate(t, privateKey, "127.0.0.1")}}
	deploykey.RequireClient(server.TLS, []ed25519.PublicKey{public})
	server.StartTLS()
	defer server.Close()

	app := config.App{
		Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{
			"test":  {Address: strings.TrimPrefix(server.URL, "https://")},
			"other": {Address: strings.TrimPrefix(server.URL, "https://")},
			"local": {Address: "invalid test address", Manual: true},
		},
	}
	if err := runDeploy(dir, app, hosts.Options{Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err != nil {
		t.Fatal(err)
	}
	if uploaded.Load() || activated.Load() || configSent.Load() || statusRequests.Load() != 2 {
		t.Fatal("dry run must check each host not marked manual, without mutating any")
	}
	if err := runDeploy(dir, app, hosts.Options{Host: "other", Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err != nil {
		t.Fatal(err)
	}
	if statusRequests.Load() != 3 {
		t.Fatal("dry run must check only the host named")
	}
	if err := runDeploy(dir, app, hosts.Options{Host: "missing", Timeout: 5 * time.Second}, deployOptions{noBuild: true, dryRun: true}); err == nil {
		t.Fatal("deploy to a host not in the config must fail")
	}
	if err := runDeploy(dir, app, hosts.Options{Timeout: 5 * time.Second}, deployOptions{noBuild: true}); err != nil {
		t.Fatal(err)
	}
	if !uploaded.Load() || !activated.Load() {
		t.Fatal("release was not uploaded and activated")
	}
	if err := runRollback(dir, app, hosts.Options{Timeout: 5 * time.Second}, ""); err != nil {
		t.Fatal(err)
	}
	if !rolledBack.Load() {
		t.Fatal("previous release was not selected")
	}
}

// A release with max_release_mb goes only to a node that takes that much.
func TestCheckReleaseLimitOn(t *testing.T) {
	for _, test := range []struct {
		name    string
		asked   int64
		node    int64
		wantErr string
	}{
		{"none to an older node", 0, 0, ""},
		{"none to a newer node", 0, 500, ""},
		{"some to a newer node", 32, 500, ""},
		{"some to an older node", 32, 0, "upgrade it first"},
		{"more than the node takes", 64, 32, "up to 32"},
	} {
		manifest := appbuild.Manifest{MaxReleaseMB: test.asked}
		status := nodeclient.Status{MaxReleaseMB: test.node}
		err := checkReleaseLimitOn("production", manifest, status)
		if test.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
		}
	}
}

// The signed manifest goes before the executable, so that a node can take
// the executable's limit from it, and the executable is read from its file.
func TestReleaseBody(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "app")
	err := os.WriteFile(binary, []byte("the app"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	files := releaseFiles{binary: binary, manifest: []byte("{}"), signature: []byte("sig")}
	body, contentType, err := releaseBody(files)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	var fields []string
	sent := readUpload(t, contentType, body, &fields)
	if strings.Join(fields, " ") != "manifest signature app" {
		t.Fatalf("fields sent in the order %v", fields)
	}
	if sent["manifest"] != "{}" || sent["signature"] != "sig" || sent["app"] != "the app" {
		t.Fatalf("sent %q", sent)
	}
}

// A release prefix must be hex and at least as long as ghost status shows.
func TestCheckReleasePrefix(t *testing.T) {
	for _, good := range []string{"a6df76c7f99a", "A6DF76C7F99A2", strings.Repeat("a", 64)} {
		err := checkReleasePrefix(good)
		if err != nil {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
	for _, bad := range []string{"", "a", "a6df76c7f99", "a6df76c7f99g", "a6df76c7f99a-", strings.Repeat("a", 65)} {
		err := checkReleasePrefix(bad)
		if err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A prefix picks the one release it begins, and refuses none or several.
func TestMatchRelease(t *testing.T) {
	first := "a6df76c7f99a" + strings.Repeat("1", 52)
	second := "a6df76c7f99a" + strings.Repeat("2", 52)
	other := "594b13cc4cc0" + strings.Repeat("3", 52)
	ids := []string{first, second, other}

	got, err := matchRelease(ids, "594b13cc4cc0")
	if err != nil || got != other {
		t.Errorf("matchRelease(594b13cc4cc0) = %q, %v", got, err)
	}
	got, err = matchRelease(ids, first[:13])
	if err != nil || got != first {
		t.Errorf("matchRelease(%s) = %q, %v", first[:13], got, err)
	}
	_, err = matchRelease(ids, "a6df76c7f99a")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("a prefix of two releases gave %v", err)
	}
	_, err = matchRelease(ids, "ffffffffffff")
	if err == nil || !strings.Contains(err.Error(), "no release") {
		t.Errorf("a prefix of no release gave %v", err)
	}
}

func TestLocalBuild(t *testing.T) {
	dir := t.TempDir()
	local, err := localBuild(dir, nodeclient.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if local != "" {
		t.Fatalf("no manifest gave %q", local)
	}
	err = os.MkdirAll(filepath.Join(dir, "bin"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, "bin", "manifest.json"), []byte(`{"sha256":"abc"}`), 0644)
	if err != nil {
		t.Fatal(err)
	}
	local, err = localBuild(dir, nodeclient.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if local != "abc" {
		t.Fatalf("got %q, want abc", local)
	}
}

func TestLocalPlace(t *testing.T) {
	status := nodeclient.Status{Current: "a", Selected: "b", Previous: "c"}
	for local, want := range map[string]string{
		"a": "running",
		"b": "selected",
		"c": "previous",
		"d": "not on this host",
	} {
		got := localPlace(local, status)
		if got != want {
			t.Errorf("localPlace(%q) = %q, want %q", local, got, want)
		}
	}
}

func TestOtherReleases(t *testing.T) {
	status := nodeclient.Status{Current: "a", Selected: "b", Previous: "c", Releases: []string{"a", "b", "c", "d"}}
	got := otherReleases(status)
	if len(got) != 1 || got[0] != "d" {
		t.Fatalf("otherReleases = %q, want [d]", got)
	}
	status.Releases = []string{"a", "c"}
	got = otherReleases(status)
	if len(got) != 0 {
		t.Fatalf("otherReleases = %q, want none", got)
	}
}

func TestMebibytes(t *testing.T) {
	for size, want := range map[int64]string{0: "0.0 MiB", 3856105: "3.7 MiB", 63 << 20: "63.0 MiB"} {
		got := mebibytes(size)
		if got != want {
			t.Errorf("mebibytes(%d) = %q, want %q", size, got, want)
		}
	}
}

func TestDiskUsed(t *testing.T) {
	var disk nodeclient.DiskSpace
	err := json.Unmarshal([]byte(`{"size":59113472,"free":2097152,"used":[{"name":"releases","bytes":30670848},{"name":"services","bytes":15335424},{"name":"boot","bytes":6606028}]}`), &disk)
	if err != nil {
		t.Fatal(err)
	}
	got := diskUsed(disk)
	want := "releases 29.2 MiB, services 14.6 MiB, boot 6.3 MiB"
	if got != want {
		t.Errorf("diskUsed = %q, want %q", got, want)
	}
}

func TestHandshakeLine(t *testing.T) {
	at := time.Date(2026, 12, 7, 23, 40, 0, 0, time.UTC)
	got := handshakeLine("https", nodeclient.FailedHandshakes{Failed: 37, Last: "192.0.2.4:51234: EOF\x1b[2J", LastAt: at})
	want := "37 failed client handshakes on HTTPS since boot, the last at 2026-12-07T23:40:00Z from 192.0.2.4:51234: EOF"
	if !strings.HasPrefix(got, want) || strings.Contains(got, "\x1b") {
		t.Fatalf("got %q", got)
	}
	if got := handshakeLine("deploy", nodeclient.FailedHandshakes{Failed: 1, LastAt: at}); !strings.Contains(got, "on the deploy API") {
		t.Fatalf("got %q", got)
	}
}

func TestUpdatesLine(t *testing.T) {
	checked := time.Date(2026, 12, 9, 2, 10, 0, 0, time.UTC)
	earlier := checked.Add(-24 * time.Hour)
	for _, test := range []struct {
		updates nodeclient.Updates
		want    string
	}{
		{nodeclient.Updates{Channel: "none", Window: "tue 01:30"}, "files from no release; automatic upgrades are off"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30"}, "files from no release; follows stable, window tue 01:30 UTC; not checked yet"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", Staged: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"release 2026.12.2; follows stable, window tue 01:30 UTC; stable names 2026.12.3, checked 9 Dec 02:10; 2026.12.3 is staged for the window"},
		{nodeclient.Updates{Channel: "testing", Window: "wed 03:00", Running: "2026.12.2", Failed: "2026.12.3", LastCheck: &checked, LastSuccess: &earlier},
			"release 2026.12.2; follows testing, window wed 03:00 UTC; the last check, 9 Dec 02:10, failed; fell back from 2026.12.3"},
	} {
		got := updatesLine(test.updates)
		if got != test.want {
			t.Errorf("got  %s\nwant %s", got, test.want)
		}
	}
}

func TestUpdatesShort(t *testing.T) {
	checked := time.Date(2026, 12, 9, 2, 10, 0, 0, time.UTC)
	earlier := checked.Add(-24 * time.Hour)
	for _, test := range []struct {
		updates nodeclient.Updates
		want    string
	}{
		{nodeclient.Updates{Channel: "none", Window: "tue 01:30"}, "automatic upgrades are off"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30"}, "follows stable, window tue 01:30 UTC; not checked yet"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", Staged: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; 2026.12.3 is staged for the window"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.2", Newest: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; stable names 2026.12.3, checked 9 Dec 02:10"},
		{nodeclient.Updates{Channel: "stable", Window: "tue 01:30", Running: "2026.12.3", Newest: "2026.12.3", LastCheck: &checked, LastSuccess: &checked},
			"follows stable, window tue 01:30 UTC; up to date, checked 9 Dec 02:10"},
		{nodeclient.Updates{Channel: "testing", Window: "wed 03:00", Running: "2026.12.2", Failed: "2026.12.3", LastCheck: &checked, LastSuccess: &earlier},
			"follows testing, window wed 03:00 UTC; the last check, 9 Dec 02:10, failed; fell back from 2026.12.3"},
	} {
		got := updatesShort(test.updates)
		if got != test.want {
			t.Errorf("got  %s\nwant %s", got, test.want)
		}
	}
}

// A healthy node's status is the app's state and releases, the system and
// the disk, with releases by their first 12 characters.
func TestPrintStatus(t *testing.T) {
	var out strings.Builder
	printStatus(&out, statusFixture())
	want := `web on production (203.0.113.10:44678)
  State:     active
  Running:   aaaaaaaaaaaa (local build)
  Previous:  bbbbbbbbbbbb
  System:    release 2026.12.5, Linux 7.3.8
  Updates:   follows stable, window sat 03:00 UTC; 2026.12.6 is staged for the window
  Disk:      90.0 MiB free of 100.0 MiB
`
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// What is wrong shows without -v: a startup error, restarts, an activation
// error, a selected release that is not running and a local build that is
// not deployed.
func TestPrintStatusShowsProblems(t *testing.T) {
	view := statusFixture()
	restarts := uint64(3)
	view.status.Restarts = &restarts
	view.status.StartupError = "the release did not start"
	view.status.Activation.Error = "health check failed"
	view.status.Selected = strings.Repeat("e", 64)
	view.local = strings.Repeat("f", 64)
	var out strings.Builder
	printStatus(&out, view)
	for _, line := range []string{
		"  Startup:   the release did not start\n",
		"  State:     active, 3 restarts since activation or boot\n",
		"  Detail:    health check failed\n",
		"  Running:   aaaaaaaaaaaa\n",
		"  Selected:  eeeeeeeeeeee\n",
		"  Local:     ffffffffffff (not on this host)\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("the status lacks %q:\n%s", line, out.String())
		}
	}
}

// A volume shows under the disk by its name, with its free space and size
// once the node has mounted it, and no line shows when there is none.
func TestPrintStatusVolume(t *testing.T) {
	tests := []struct {
		volume *nodeclient.Volume
		want   string
	}{
		{nil, ""},
		{&nodeclient.Volume{Name: "volume-ghost"}, "  Volume:    volume-ghost\n"},
		{&nodeclient.Volume{Name: "volume-ghost", Size: 200 << 20, Free: 150 << 20}, "  Volume:    volume-ghost, 150.0 MiB free of 200.0 MiB\n"},
	}
	for _, test := range tests {
		view := statusFixture()
		view.status.Volume = test.volume
		var out strings.Builder
		printStatus(&out, view)
		disk := "  Disk:      90.0 MiB free of 100.0 MiB\n"
		if !strings.Contains(out.String(), disk+test.want) {
			t.Errorf("volume %+v: got\n%s\nwant %q under the disk", test.volume, out.String(), test.want)
		}
		if test.volume == nil && strings.Contains(out.String(), "Volume:") {
			t.Errorf("no volume: got a volume line\n%s", out.String())
		}
	}
}

// ghost status -v keeps every line, with full release IDs.
func TestPrintFullStatus(t *testing.T) {
	var out strings.Builder
	printFullStatus(&out, statusFixture())
	for _, line := range []string{
		"  Running:   " + strings.Repeat("a", 64) + "\n",
		"  Restarts:  0 since activation or boot\n",
		"  Health:    /health\n",
		"  GoHost:    " + strings.Repeat("c", 64) + "\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("the full status lacks %q:\n%s", line, out.String())
		}
	}
}

// TestRestart restarts an enrolled node behind the deploy API. The node's
// restart is a new deploy API over the same store, as a boot is.
func TestRestart(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials", "deploy")
	store := filepath.Join(dir, "store")
	for _, path := range []string{credentials, filepath.Join(store, "releases"), filepath.Join(store, "boot")} {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(credentials, "key"), private.Seed(), 0600)
	if err != nil {
		t.Fatal(err)
	}
	keyring := bakedKeyring(t, giveKeyList(t, filepath.Dir(credentials)))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

	var live atomic.Pointer[http.Handler]
	var restarts atomic.Int32
	// oldGoHost makes the node a GoHost too old for this ghost, which has no
	// update client.
	var oldGoHost atomic.Bool
	var boot func(started time.Time, times *hostapi.BootTimes)
	boot = func(started time.Time, times *hostapi.BootTimes) {
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: "gohost",
			Configure: func(settings.Node) error { return nil }, Boot: times, Uptime: func() time.Duration { return time.Since(started) }}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		if !oldGoHost.Load() {
			api.Updates = noUpdates
		}
		api.Restart = func() {
			restarts.Add(1)
			boot(time.Now(), &hostapi.BootTimes{Stopping: 100})
		}
		handler := api.Handler()
		live.Store(&handler)
	}
	// The node has been up for an hour.
	boot(time.Now().Add(-time.Hour), &hostapi.BootTimes{Kernel: 900})
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	originalDial, originalPoll := nodeclient.Dial, restartPoll
	nodeclient.Dial, restartPoll = pipes.dial, time.Millisecond
	t.Cleanup(func() { nodeclient.Dial, restartPoll = originalDial, originalPoll })

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	answers(t)
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}

	service := config.App{Name: "agent", Kind: config.KindService, Secrets: filepath.Join(dir, "credentials"), Hosts: app.Hosts}
	err = runRestart(service, options)
	if err == nil || restarts.Load() != 0 {
		t.Fatalf("restarted from a service's folder: %v", err)
	}
	result, err := restartHost(app, "test", options)
	if err != nil {
		t.Fatal(err)
	}
	if restarts.Load() != 1 {
		t.Fatalf("the node restarted %d times", restarts.Load())
	}
	if result.Times.Stopping != 100 || result.Times.Total <= 0 {
		t.Fatalf("times: %+v", result.Times)
	}
	// A second restart takes a new one-time value, and works too.
	err = runRestart(app, options)
	if err != nil || restarts.Load() != 2 {
		t.Fatalf("a second restart: %v, %d restarts", err, restarts.Load())
	}

	// A GoHost too old for this ghost is told to upgrade first.
	oldGoHost.Store(true)
	boot(time.Now(), &hostapi.BootTimes{})
	err = runRestart(app, options)
	if !errors.Is(err, nodeclient.ErrOldImage) || restarts.Load() != 2 {
		t.Fatalf("restarted an old GoHost: %v", err)
	}
}

// TestUpgrade sends kernels and initramfs to an enrolled node behind the
// deploy API, always as a pair: a local build, a release named, and the
// release the node's channel names. The node's restart is a new deploy API
// and update client over the same store, as a boot is.
func TestUpgrade(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials", "deploy")
	store := filepath.Join(dir, "store")
	for _, path := range []string{credentials, filepath.Join(store, "releases"), filepath.Join(store, "boot", "grub")} {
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
	secrets := filepath.Dir(credentials)
	keyring := bakedKeyring(t, giveKeyList(t, secrets))
	bootFile := filepath.Join(store, "boot", "initramfs.cpio.gz")
	write(bootFile, []byte("\x1f\x8bfirst"))
	kernelFile := filepath.Join(store, "boot", "bzImage")
	write(kernelFile, bzImage("first"))
	node, err := identity.Load(filepath.Join(store, "identity"))
	if err != nil {
		t.Fatal(err)
	}

	// boot serves a deploy API as a node that has just started does, with
	// an update client unless old is set.
	var live atomic.Pointer[http.Handler]
	var restarts atomic.Int32
	// broken makes the node answer nothing after its next restart.
	var broken atomic.Bool
	// badTry makes the next new pair fail to boot, so the node falls back.
	var badTry atomic.Bool
	// old makes the node's GoHost one with no update client.
	var old atomic.Bool
	var channel atomic.Value
	channel.Store(settings.ChannelNone)
	grubEnv := filepath.Join(store, "boot", "grub", "grubenv")
	var boot func()
	boot = func() {
		started := time.Now()
		// GRUB boots a new pair once, clearing try first.
		env, err := os.ReadFile(grubEnv)
		tried := err == nil && bytes.Contains(env, []byte("try=release\n"))
		write(grubEnv, []byte("cleared"))
		if badTry.Swap(false) {
			tried = false
		}
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, GoHost: "gohost",
			Configure: func(settings.Node) error { return nil }, Uptime: func() time.Duration { return time.Since(started) },
			Restart: func() {
				restarts.Add(1)
				boot()
			}}
		stored, err := settings.Load(filepath.Join(store, hostapi.SettingsFile))
		if err == nil {
			api.App = stored.App
		}
		api.Kernel, api.Initramfs, err = hostapi.Booted(store, tried)
		if err != nil {
			t.Error(err)
		}
		if tried {
			err = api.ConfirmTry()
			if err != nil {
				t.Error(err)
			}
		}
		if !old.Load() {
			client := &update.Client{Dir: filepath.Join(store, "updates"), Keyring: keyring,
				Settings: func() settings.Node {
					return settings.Node{App: "demo", UpdateChannel: channel.Load().(string)}
				},
				Booted: update.Booted{Kernel: api.Kernel, Initramfs: api.Initramfs}, Try: api.TryRelease}
			err = client.Open(tried)
			if err != nil {
				t.Error(err)
			}
			api.Release = client.Push
			api.Updates = func() any { return client.Status() }
		}
		handler := api.Handler()
		live.Store(&handler)
	}
	boot()
	pipes := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate}
	deploykey.RequireClient(serverTLS, []ed25519.PublicKey{public})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken.Load() && restarts.Load() == 6 {
			http.Error(w, `{"error":"starting"}`, http.StatusServiceUnavailable)
			return
		}
		(*live.Load()).ServeHTTP(w, r)
	})}
	go server.Serve(tls.NewListener(pipes, serverTLS))
	defer server.Close()
	hub := githubtest.New()
	originalDial, originalPoll, originalReleases := nodeclient.Dial, upgradePoll, projectReleases
	nodeclient.Dial, upgradePoll, projectReleases = pipes.dial, time.Millisecond, hub
	t.Cleanup(func() { nodeclient.Dial, upgradePoll, projectReleases = originalDial, originalPoll, originalReleases })
	answers(t)

	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
	local := upgradeOptions{local: true}
	// What make image built, in output/ at the module root.
	write(filepath.Join(dir, "go.mod"), []byte("module demo\n"))
	err = os.MkdirAll(filepath.Join(dir, "output"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "output", "initramfs-node.cpio.gz"), []byte("\x1f\x8bsecond"))
	write(filepath.Join(dir, "output", "bzImage"), bzImage("second"))
	expect := func(what string, kernel, initramfs []byte, count int32) {
		t.Helper()
		stored, err := os.ReadFile(kernelFile)
		if err != nil || !bytes.Equal(stored, kernel) {
			t.Fatalf("%s: the node's kernel is not the one expected: %v", what, err)
		}
		stored, err = os.ReadFile(bootFile)
		if err != nil || !bytes.Equal(stored, initramfs) {
			t.Fatalf("%s: the node's boot file is %q", what, stored)
		}
		if restarts.Load() != count {
			t.Fatalf("%s: %d restarts, want %d", what, restarts.Load(), count)
		}
	}

	// A node with no settings is enrolled first.
	err = runUpgrade(dir, app, options, local)
	if err == nil {
		t.Fatal("upgraded a node that is not enrolled")
	}
	expect("not enrolled", bzImage("first"), []byte("\x1f\x8bfirst"), 0)
	err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		config config.App
		choice upgradeOptions
	}{
		"local and a release":      {app, upgradeOptions{local: true, release: "2026.12.4"}},
		"a kernel without --local": {app, upgradeOptions{kernel: filepath.Join(dir, "output", "bzImage")}},
		"a bad release":            {app, upgradeOptions{release: "r12"}},
		"a missing file":           {app, upgradeOptions{local: true, kernel: filepath.Join(dir, "missing")}},
		"no channel":               {app, upgradeOptions{}},
		"a release not published":  {app, upgradeOptions{release: "2026.12.9"}},
		"a service's folder": {config.App{Name: "agent", Kind: config.KindService, Secrets: filepath.Join(dir, "credentials"),
			Hosts: app.Hosts}, local},
	} {
		err = runUpgrade(dir, test.config, options, test.choice)
		if err == nil {
			t.Errorf("%s: upgraded", name)
		}
	}
	// What is not a kernel is refused by the node.
	wrong := filepath.Join(dir, "app")
	write(wrong, []byte("an app"))
	err = runUpgrade(dir, app, options, upgradeOptions{local: true, kernel: wrong})
	if err == nil || !strings.Contains(err.Error(), "bzImage") {
		t.Errorf("sent an app as a kernel: %v", err)
	}
	expect("refused", bzImage("first"), []byte("\x1f\x8bfirst"), 0)

	// A local build sends both files with one restart, and the node reports
	// the build.
	err = runUpgrade(dir, app, options, local)
	if err != nil {
		t.Fatal(err)
	}
	expect("a local build", bzImage("second"), []byte("\x1f\x8bsecond"), 1)
	status, err := readHostStatus(app, "test", options)
	if err != nil || status.Updates == nil || !strings.HasPrefix(status.Updates.Build, "local-") || status.Updates.Running != "" {
		t.Fatalf("status after a local build: %+v, %v", status.Updates, err)
	}
	// The same pair again changes nothing.
	err = runUpgrade(dir, app, options, local)
	if err != nil {
		t.Fatal(err)
	}
	expect("the same build again", bzImage("second"), []byte("\x1f\x8bsecond"), 1)

	// --initramfs sends another boot file with the kernel make image built.
	next := filepath.Join(dir, "initramfs-other.cpio.gz")
	write(next, []byte("\x1f\x8bthird"))
	err = runUpgrade(dir, app, options, upgradeOptions{local: true, initramfs: next})
	if err != nil {
		t.Fatal(err)
	}
	expect("another boot file", bzImage("second"), []byte("\x1f\x8bthird"), 2)

	// A pair that does not boot leaves the node on both files it had.
	badTry.Store(true)
	write(filepath.Join(dir, "output", "bzImage"), bzImage("bad"))
	err = runUpgrade(dir, app, options, local)
	if err == nil || !strings.Contains(err.Error(), "fell back") {
		t.Fatalf("a pair that did not boot: %v", err)
	}
	expect("fell back", bzImage("second"), []byte("\x1f\x8bthird"), 3)

	// A release named is fetched, checked and sent whole.
	publish := func(text string) {
		t.Helper()
		version, _ := release.ParseVersion(text)
		kernel, initramfs := bzImage("release "+text), []byte("\x1f\x8brelease "+text)
		manifest, err := release.SignManifest(release.Manifest{Version: version, Ghost: "v0.1.0", Files: []release.File{
			{Name: systemrelease.Kernel, SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
			{Name: systemrelease.Initramfs, SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
		}}, keys.Ed25519Signer(private))
		if err != nil {
			t.Fatal(err)
		}
		hub.Releases[version.Tag()] = map[string][]byte{systemrelease.ManifestFile: manifest, systemrelease.Kernel: kernel, systemrelease.Initramfs: initramfs}
	}
	publish("2026.12.4")
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if err != nil {
		t.Fatal(err)
	}
	expect("a release", bzImage("release 2026.12.4"), []byte("\x1f\x8brelease 2026.12.4"), 4)
	status, err = readHostStatus(app, "test", options)
	if err != nil || status.Updates.Running != "2026.12.4" || status.Updates.Build != "" {
		t.Fatalf("status after a release: %+v, %v", status.Updates, err)
	}
	// The node runs it, so sending it again changes nothing.
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if err != nil {
		t.Fatal(err)
	}
	expect("the release again", bzImage("release 2026.12.4"), []byte("\x1f\x8brelease 2026.12.4"), 4)

	// With no options, ghost sends the release the node's channel names.
	publish("2026.12.5")
	channel.Store(release.Testing)
	boot()
	point := func(revision uint64, text string) {
		t.Helper()
		version, _ := release.ParseVersion(text)
		data, err := release.SignChannel(release.Channel{Channel: release.Testing, Revision: revision, Version: version,
			Manifest: release.HashFile(hub.Releases[version.Tag()][systemrelease.ManifestFile])}, keys.Ed25519Signer(private))
		if err != nil {
			t.Fatal(err)
		}
		hub.Releases[github.ChannelsRelease] = map[string][]byte{release.Testing + ".json": data}
	}
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err == nil || !strings.Contains(err.Error(), "no release is published") {
		t.Fatalf("a channel with no file: %v", err)
	}
	point(1, "2026.12.5")
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expect("the channel's release", bzImage("release 2026.12.5"), []byte("\x1f\x8brelease 2026.12.5"), 5)
	// A manifest replaced since the channel named it is refused.
	publish("2026.12.6")
	point(2, "2026.12.6")
	hub.Releases["r2026.12.6"][systemrelease.ManifestFile] = hub.Releases["r2026.12.4"][systemrelease.ManifestFile]
	err = runUpgrade(dir, app, options, upgradeOptions{})
	if err == nil {
		t.Fatal("sent a release whose manifest is not the one its channel names")
	}
	expect("a replaced manifest", bzImage("release 2026.12.5"), []byte("\x1f\x8brelease 2026.12.5"), 5)

	// A node that takes the pair and never answers again is a failure.
	broken.Store(true)
	// Long enough for the node's pause before it restarts.
	options.Timeout = time.Second
	err = runUpgrade(dir, app, options, local)
	if err == nil || !strings.Contains(err.Error(), "did not come back") || restarts.Load() != 6 {
		t.Fatalf("a node that did not come back: %v, %d restarts", err, restarts.Load())
	}
	broken.Store(false)

	// A GoHost with no update client is too old for this ghost, and is sent
	// nothing.
	options.Timeout = 10 * time.Second
	old.Store(true)
	boot()
	err = runUpgrade(dir, app, options, upgradeOptions{release: "2026.12.4"})
	if !errors.Is(err, nodeclient.ErrOldImage) {
		t.Fatalf("an old GoHost: %v", err)
	}
}

// TestUpgradeNeedsReleaseKey refuses an upgrade before it reaches any host
// when the key list does not let the deploy key sign releases.
func TestUpgradeNeedsReleaseKey(t *testing.T) {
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
	kernel := filepath.Join(dir, "bzImage")
	err = os.WriteFile(kernel, bzImage("second"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	initramfs := filepath.Join(dir, "initramfs-node.cpio.gz")
	err = os.WriteFile(initramfs, []byte("\x1f\x8bsecond"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	originalDial := nodeclient.Dial
	nodeclient.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no network in this test")
	}
	t.Cleanup(func() { nodeclient.Dial = originalDial })
	app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
		Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678"}}}
	options := hosts.Options{Timeout: time.Second, JSON: true}

	// Without a key list the node trusts its image's key, so ghost goes on
	// to the host.
	err = keylist.CheckReleaseKey(secrets)
	if err != nil {
		t.Fatalf("no key list: %v", err)
	}

	root, err := keys.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	deploy := keys.Ed25519Signer(private).Public()
	writeList := func(version uint64, entry keys.Entry) {
		t.Helper()
		list := keys.List{Name: keylist.Name, Version: version, Keys: []keys.Entry{
			{Key: root.Public(), Scopes: []string{keys.ScopeRoot}}, entry,
		}}
		envelope, err := keys.SignList(list, root)
		if err != nil {
			t.Fatal(err)
		}
		err = keylist.Write(secrets, envelope, true)
		if err != nil {
			t.Fatal(err)
		}
	}

	writeList(1, keys.Entry{Key: deploy, Scopes: keys.DeployScopes})
	err = keylist.CheckReleaseKey(secrets)
	if err != nil {
		t.Fatalf("a deploy key with the release scope: %v", err)
	}

	for name, entry := range map[string]keys.Entry{
		"no release scope": {Key: deploy, Scopes: []string{keys.ScopeDeploy}, Apps: []string{"demo"}},
		"expired":          {Key: deploy, Scopes: keys.DeployScopes, Expires: time.Now().Add(-time.Hour)},
	} {
		writeList(2, entry)
		err = runUpgrade(dir, app, options, upgradeOptions{local: true, kernel: kernel, initramfs: initramfs})
		if err == nil || !strings.Contains(err.Error(), "sign releases") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("reached a host with a key that may not sign releases")
	}
}

// TestRelease verifies a build against CI's, publishes it to the testing
// channel and promotes it to stable, as a maintainer does.
func TestRelease(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, err := release.ParseVersion("2026.12.2")
	if err != nil {
		t.Fatal(err)
	}
	builds := 0
	built := buildRelease(root, &builds)
	hub := githubtest.New()
	keyring, err := keylist.Keyring(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	manifestPath := filepath.Join(root, releaseOutput, systemrelease.ManifestFile)

	// A build that differs from CI's is not signed.
	different := maps.Clone(builtFiles)
	different["initramfs-node.cpio.gz"] = []byte("another initramfs")
	hub.Builds["r2026.12.2"] = different
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "initramfs-node.cpio.gz") || config.Exists(manifestPath) {
		t.Fatalf("verified a build that differs from CI's: %v", err)
	}
	// Nor is a release with no tag, which is not built.
	builds = 0
	other, _ := release.ParseVersion("2026.12.3")
	err = verifyRelease(root, secrets, other, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no tag") || builds != 0 {
		t.Fatalf("verified a release with no tag: %v, %d builds", err, builds)
	}
	// A release CI has not built is not built here either.
	delete(hub.Builds, "r2026.12.2")
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no CI build") || builds != 0 {
		t.Fatalf("verified a release CI has not built: %v, %d builds", err, builds)
	}
	// A build here that fails stops verify.
	hub.Builds["r2026.12.2"] = builtFiles
	failed := func() error { return fmt.Errorf("make release-hashes: exit status 2") }
	err = verifyRelease(root, secrets, version, "", failed, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "exit status 2") || config.Exists(manifestPath) {
		t.Fatalf("verified after a failed build: %v", err)
	}

	// The same build is signed, with the node's files only and the newest v
	// tag as the oldest ghost.
	hub.Builds["r2026.12.2"] = builtFiles
	err = verifyRelease(root, secrets, version, "", built, hub, &out)
	if err != nil || builds != 1 {
		t.Fatalf("verify: %v, %d builds", err, builds)
	}
	// Only a verify that succeeded says so, last, after a blank line.
	verified := "\n\nRelease verified, publish with: ghost release publish 2026.12.2\n"
	if !strings.HasSuffix(out.String(), verified) || strings.Count(out.String(), "Release verified") != 1 {
		t.Fatalf("verify did not end by saying the release was verified:\n%s", out.String())
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := release.OpenManifest(data, keyring)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != version || manifest.Ghost != "v0.1.0" || len(manifest.Files) != 3 {
		t.Fatalf("manifest: %+v", manifest)
	}
	if _, ok := manifest.File("ghost-linux-amd64"); ok {
		t.Fatal("the manifest names ghost")
	}

	// Publishing attaches the files and the manifest, then moves testing.
	err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	published := hub.Releases["r2026.12.2"]
	if len(published) != 4 || published[systemrelease.ManifestFile] == nil || published["bzImage"] == nil {
		t.Fatalf("published %v", slicesOf(published))
	}
	testing1 := channelAt(t, hub, keyring, release.Testing)
	if testing1.Revision != 1 || testing1.Version != version || testing1.Manifest != release.HashFile(data) {
		t.Fatalf("testing channel: %+v", testing1)
	}
	if _, ok := hub.Releases[github.ChannelsRelease]["stable.json"]; ok {
		t.Fatal("publishing moved stable")
	}

	// Promoting names the published release in stable, and again in
	// testing with the next revision.
	err = promoteRelease(secrets, release.Stable, version, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	stable := channelAt(t, hub, keyring, release.Stable)
	if stable.Revision != 1 || stable.Version != version {
		t.Fatalf("stable channel: %+v", stable)
	}
	err = promoteRelease(secrets, release.Testing, version, hub, &out)
	if err != nil {
		t.Fatal(err)
	}
	if channelAt(t, hub, keyring, release.Testing).Revision != 2 {
		t.Fatal("testing did not move to revision 2")
	}

	// A release that was never published cannot be promoted.
	err = promoteRelease(secrets, release.Stable, other, hub, &out)
	if err == nil || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("promoted a release that was not published: %v", err)
	}

	// A channel file signed by a key the list does not hold is not taken
	// as the last revision.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := release.SignChannel(release.Channel{Channel: release.Stable, Revision: 99, Version: version, Manifest: release.HashFile(data)}, keys.Ed25519Signer(stranger))
	if err != nil {
		t.Fatal(err)
	}
	hub.Releases[github.ChannelsRelease]["stable.json"] = forged
	err = promoteRelease(secrets, release.Stable, version, hub, &out)
	if err == nil {
		t.Fatal("moved a channel whose published file another key signed")
	}

	// A file changed after the manifest was signed is not published.
	writeText(t, filepath.Join(root, releaseOutput, "bzImage"), "another kernel")
	hub.Releases = map[string]map[string][]byte{}
	err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	if err == nil || len(hub.Releases) != 0 {
		t.Fatalf("published a file that does not match the manifest: %v", err)
	}
}

// TestVerifyReleaseAtTag builds a checkout that is not at the release's tag
// at the tag, and returns it afterwards to the branch it was on, or to the
// commit it was at, whether or not the build succeeded.
func TestVerifyReleaseAtTag(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, _ := release.ParseVersion("2026.12.2")
	git := func(args ...string) string {
		t.Helper()
		output, err := repo.Git(root, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(output)
	}
	tagged := git("rev-parse", "r2026.12.2^{commit}")
	writeText(t, filepath.Join(root, "README.md"), "GoHost, later\n")
	git("commit", "--quiet", "-a", "-m", "third")
	branch := git("symbolic-ref", "--short", "HEAD")
	later := git("rev-parse", "HEAD")

	builds := 0
	at := ""
	built := buildRelease(root, &builds)
	build := func() error {
		at = git("rev-parse", "HEAD")
		return built()
	}
	hub := githubtest.New()
	hub.Builds["r2026.12.2"] = builtFiles
	err := verifyRelease(root, secrets, version, "", build, hub, &strings.Builder{})
	if err != nil || builds != 1 || at != tagged {
		t.Fatalf("verified %v with %d builds at %s, not once at the tag %s", err, builds, at, tagged)
	}
	if git("symbolic-ref", "--short", "HEAD") != branch || git("rev-parse", "HEAD") != later {
		t.Fatalf("the checkout was not returned to %s", branch)
	}

	// From a detached commit, and with a build that fails.
	git("checkout", "--quiet", "--detach", "v0.1.0")
	first := git("rev-parse", "HEAD")
	failed := func() error {
		at = git("rev-parse", "HEAD")
		return errors.New("make failed")
	}
	err = verifyRelease(root, secrets, version, "", failed, hub, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "make failed") || at != tagged {
		t.Fatalf("a failed build at %s gave %v", at, err)
	}
	if git("rev-parse", "HEAD") != first {
		t.Fatalf("the checkout was not returned to %s", first)
	}

	// A change to a tracked file is refused before anything is checked out.
	writeText(t, filepath.Join(root, ".gitignore"), "output/\nchanged/\n")
	builds = 0
	err = verifyRelease(root, secrets, version, "", built, hub, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "uncommitted") || builds != 0 || git("rev-parse", "HEAD") != first {
		t.Fatalf("verified a changed checkout: %v, %d builds", err, builds)
	}
}

// TestFetchRelease gives ghost upgrade --release a published release's files
// only when they match a manifest that a key in the list signed.
func TestFetchRelease(t *testing.T) {
	root, secrets := releaseCheckout(t)
	version, _ := release.ParseVersion("2026.12.2")
	builds := 0
	built := buildRelease(root, &builds)
	hub := githubtest.New()
	hub.Builds["r2026.12.2"] = builtFiles
	var out strings.Builder
	err := verifyRelease(root, secrets, version, "", built, hub, &out)
	if err == nil {
		err = publishRelease(root, secrets, version, release.Testing, hub, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	pair, err := systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if pair.Name != "release 2026.12.2" || string(pair.Kernel.Data) != "kernel" || string(pair.Initramfs.Data) != "initramfs" ||
		pair.Kernel.Hash != release.HashFile([]byte("kernel")) {
		t.Fatalf("fetched %+v", pair)
	}
	data, err := os.ReadFile(pair.Kernel.Path)
	if err != nil || string(data) != "kernel" {
		t.Fatalf("the kernel's file: %q, %v", data, err)
	}

	// A file replaced on the release is refused.
	hub.Releases["r2026.12.2"]["bzImage"] = []byte("another kernel")
	_, err = systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err == nil {
		t.Fatal("took a kernel that does not match the manifest")
	}
	// So is a manifest a key outside the list signed.
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := release.SignManifest(release.Manifest{Version: version, Ghost: "v0.1.0", Files: []release.File{
		{Name: "bzImage", SHA256: release.HashFile([]byte("another kernel")), Size: 14},
	}}, keys.Ed25519Signer(stranger))
	if err != nil {
		t.Fatal(err)
	}
	hub.Releases["r2026.12.2"][systemrelease.ManifestFile] = forged
	_, err = systemrelease.Fetch(secrets, version, hub, t.TempDir())
	if err == nil {
		t.Fatal("took a release whose manifest another key signed")
	}
	// And a release that was never published.
	other, _ := release.ParseVersion("2026.12.3")
	_, err = systemrelease.Fetch(secrets, other, hub, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no manifest") {
		t.Fatalf("fetched an unpublished release: %v", err)
	}
}

// TestNoPrivateFiles checks that a release refuses the private image and its
// boot file, which carry the key list, and keeps the image with no keys.
func TestNoPrivateFiles(t *testing.T) {
	for _, name := range []string{"gohost-linux-7.3.8-keys.img", "initramfs-keys.cpio.gz"} {
		if isNodeFile(name) {
			t.Errorf("isNodeFile(%q) = true, want false", name)
		}
		err := checkNoPrivateFiles([]release.File{{Name: "bzImage"}, {Name: name}})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("checkNoPrivateFiles with %s: %v, want an error naming it", name, err)
		}
	}
	for _, name := range []string{"bzImage", "initramfs-node.cpio.gz", "gohost-linux-7.3.8.img"} {
		if !isNodeFile(name) {
			t.Errorf("isNodeFile(%q) = false, want true", name)
		}
	}
	err := checkNoPrivateFiles([]release.File{{Name: "bzImage"}, {Name: "initramfs-node.cpio.gz"}, {Name: "gohost-linux-7.3.8.img"}})
	if err != nil {
		t.Errorf("checkNoPrivateFiles with the release files: %v", err)
	}
}

func TestRootsAndKeyLists(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	deployPublic, err := signing.Generate(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rootAnswers(t, "", "root passphrase")
	err = makeRoot(secrets, "root", &out)
	if err != nil {
		t.Fatalf("makeRoot: %v", err)
	}
	first, list := signedList(t, secrets)
	root, err := keylist.ReadPublicKey(rootkey.Path(secrets, "root") + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if list.Version != 1 || len(list.Keys) != 2 || list.Allows(root, keys.ScopeRoot, "", time.Now()) != nil {
		t.Fatalf("first list: %+v", list)
	}
	deploy, err := keys.ParsePublicKey(deployPublic)
	if err != nil || list.Allows(deploy, keys.ScopeDeploy, "demo", time.Now()) != nil {
		t.Fatalf("the deploy key cannot deploy: %v", err)
	}
	// What a node holds once enrolled with the root.
	node, err := keys.AcceptFirst(first, []keys.PublicKey{root}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(rootkey.Path(secrets, "root"))
	if err != nil || !passphrase.IsSealed(data) {
		t.Fatalf("the root is not sealed: %v", err)
	}
	err = makeRoot(secrets, "other", &out)
	if err == nil {
		t.Fatal("made a second first list")
	}

	// A key for CI that can deploy one app, for a year.
	rootAnswers(t, "root passphrase", "")
	ci, err := keys.ParsePublicKey("ed25519:" + strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	options := keysOptions{label: "ci", scopes: "deploy", apps: "demo", expires: time.Now().AddDate(1, 0, 0).Format(time.DateOnly)}
	err = addKey(secrets, ci.String(), options, &out)
	if err != nil {
		t.Fatalf("addKey: %v", err)
	}
	second, _ := signedList(t, secrets)
	node, err = node.Accept(second, time.Now())
	if err != nil {
		t.Fatalf("a node refused version 2: %v", err)
	}
	if node.Allows(ci, keys.ScopeDeploy, "demo", time.Now()) != nil || node.Allows(ci, keys.ScopeDeploy, "other", time.Now()) == nil {
		t.Fatal("the CI key's apps are wrong")
	}
	err = addKey(secrets, ci.String(), keysOptions{}, &out)
	if err == nil {
		t.Fatal("added a key twice")
	}
	err = addKey(secrets, strings.Repeat("ab", 32), keysOptions{}, &out)
	if err == nil {
		t.Fatal("added a bare hex key")
	}

	// A second root, which can then sign alone.
	rootAnswers(t, "root passphrase", "spare passphrase")
	err = addRoot(secrets, "spare", rootOptions{root: "root"}, &out)
	if err != nil {
		t.Fatalf("addRoot: %v", err)
	}
	third, _ := signedList(t, secrets)
	node, err = node.Accept(third, time.Now())
	if err != nil {
		t.Fatalf("a node refused version 3: %v", err)
	}
	rootAnswers(t, "spare passphrase", "")
	err = removeKey(secrets, "ci", keysOptions{}, &out)
	if err == nil {
		t.Fatal("chose a root when two are on this machine")
	}
	// A root is removed with ghost root remove, and a deploy key without.
	err = removeKey(secrets, "root", keysOptions{root: "spare"}, &out)
	if err == nil || !strings.Contains(err.Error(), "ghost root remove") {
		t.Fatalf("ghost keys remove took a root: %v", err)
	}
	err = removeRoot(secrets, "ci", rootOptions{root: "spare"}, &out)
	if err == nil || !strings.Contains(err.Error(), "not a root") {
		t.Fatalf("ghost root remove took a deploy key: %v", err)
	}
	err = removeRoot(secrets, "root", rootOptions{root: "spare"}, &out)
	if err != nil {
		t.Fatalf("the spare root could not remove the first: %v", err)
	}
	fourth, list := signedList(t, secrets)
	node, err = node.Accept(fourth, time.Now())
	if err != nil {
		t.Fatalf("a node refused version 4: %v", err)
	}
	if list.Version != 4 || node.Allows(root, keys.ScopeRoot, "", time.Now()) == nil {
		t.Fatal("the first root is still in the list")
	}
	// The removed root can no longer sign, and the last root stays.
	rootAnswers(t, "root passphrase", "")
	err = removeKey(secrets, "ci", keysOptions{root: "root"}, &out)
	if err == nil {
		t.Fatal("a removed root signed")
	}
	rootAnswers(t, "spare passphrase", "")
	err = removeRoot(secrets, "spare", rootOptions{}, &out)
	if err == nil {
		t.Fatal("removed the last root")
	}
	// A wrong passphrase changes nothing.
	rootAnswers(t, "wrong", "")
	err = removeKey(secrets, "ci", keysOptions{}, &out)
	if err == nil {
		t.Fatal("signed with a wrong passphrase")
	}
	_, list = signedList(t, secrets)
	if list.Version != 4 {
		t.Fatalf("version %d after failures", list.Version)
	}
	// An older list cannot be put back in place of the node's.
	_, err = node.Accept(second, time.Now())
	if err == nil {
		t.Fatal("a node took an older list")
	}
}

func TestRootNeedsAPassphrase(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	answers(t, "", "")
	err := makeRoot(secrets, "root", &bytes.Buffer{})
	if err == nil {
		t.Fatal("made a root with no passphrase")
	}
	if config.Exists(rootkey.Path(secrets, "root")) || config.Exists(keylist.Path(secrets)) {
		t.Fatal("a failed root left files")
	}
	answers(t, "p", "p")
	err = makeRoot(secrets, "Bad Label", &bytes.Buffer{})
	if err == nil {
		t.Fatal("took an invalid label")
	}
}

func TestRootFile(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	rootAnswers(t, "root passphrase", "root passphrase")
	err := makeRoot(secrets, "root", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	// The root goes to a USB stick, whose files have loose modes, without
	// its public key.
	stick := t.TempDir()
	moved := filepath.Join(stick, "root.key")
	err = os.Rename(rootkey.Path(secrets, "root"), moved)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Chmod(moved, 0755)
	if err != nil {
		t.Fatal(err)
	}
	ci := "ed25519:" + strings.Repeat("ab", 32)
	err = addKey(secrets, ci, keysOptions{label: "ci"}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("signed with no root on this machine")
	}
	err = addKey(secrets, ci, keysOptions{label: "ci", root: "root", rootFile: moved}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("took both --root and --root-file")
	}
	err = addKey(secrets, ci, keysOptions{label: "ci", rootFile: moved}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("--root-file: %v", err)
	}
	_, list := signedList(t, secrets)
	if list.Version != 2 {
		t.Fatalf("version %d", list.Version)
	}

	// With its public key beside it, a root not in the list is refused before
	// its passphrase is asked for.
	other := filepath.Join(t.TempDir(), "other")
	rootAnswers(t, "", "other passphrase")
	_, err = rootkey.Create(other, "other", rootkey.NewPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	asked := answers(t)
	t.Setenv(rootkey.Passphrase.Variable, "")
	err = removeKey(secrets, "ci", keysOptions{rootFile: rootkey.Path(other, "other")}, &bytes.Buffer{})
	if err == nil || *asked != 0 {
		t.Fatalf("a root not in the list: %v, asked %d times", err, *asked)
	}
	// Without its public key, it is refused once opened.
	err = os.Remove(rootkey.Path(other, "other") + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(rootkey.Passphrase.Variable, "other passphrase")
	err = removeKey(secrets, "ci", keysOptions{rootFile: rootkey.Path(other, "other")}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("a root not in the list signed")
	}
	_, list = signedList(t, secrets)
	if list.Version != 2 {
		t.Fatalf("version %d after a refused root", list.Version)
	}
}

// TestRootWithOldDeployKey makes the first list with a deploy key written as
// bare hex, as ghost wrote them before keys named their algorithm.
func TestRootWithOldDeployKey(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	deployPublic, err := signing.Generate(secrets)
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := keys.ParsePublicKey(deployPublic)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := deploy.Ed25519()
	err = os.WriteFile(signing.Path(secrets)+".pub", []byte(hex.EncodeToString(raw)+"\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	rootAnswers(t, "", "root passphrase")
	var out bytes.Buffer
	err = makeRoot(secrets, "root", &out)
	if err != nil {
		t.Fatalf("makeRoot: %v", err)
	}
	_, list := signedList(t, secrets)
	if list.Allows(deploy, keys.ScopeEnrol, "", time.Now()) != nil {
		t.Fatalf("list: %+v", list)
	}
}

// TestRootNeedsGoodDeployKey leaves no root behind when the deploy key
// cannot be read.
func TestRootNeedsGoodDeployKey(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	_, err := signing.Generate(secrets)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(signing.Path(secrets)+".pub", []byte("not a key\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	rootAnswers(t, "", "root passphrase")
	err = makeRoot(secrets, "root", &bytes.Buffer{})
	if err == nil || config.Exists(filepath.Dir(rootkey.Path(secrets, "root"))) {
		t.Fatalf("a bad deploy key: %v, root left %v", err, config.Exists(filepath.Dir(rootkey.Path(secrets, "root"))))
	}
}

// A root made with no one to type takes its passphrase from
// GHOST_NEW_ROOT_PASSPHRASE, as make check-rotate does, and the deploy key's
// passphrase is never taken for a new one.
func TestNewRootPassphraseFromEnvironment(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	answers(t)
	t.Setenv(rootkey.NewPassphrase.Variable, "new root passphrase")
	err := makeRoot(secrets, "root", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(rootkey.Passphrase.Variable, "new root passphrase")
	_, err = rootkey.OpenSigning(secrets, mustOwnList(t, secrets), "", "")
	if err != nil {
		t.Fatalf("the root does not open with the passphrase it was made with: %v", err)
	}
	t.Setenv(signing.Passphrase.Variable, "deploy passphrase")
	_, err = signing.Passphrase.Fresh()
	if !errors.Is(err, passphrase.ErrNoTerminal) {
		t.Fatalf("a new deploy key passphrase came from the environment: %v", err)
	}
}
