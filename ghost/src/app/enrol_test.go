package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testkeys"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/internal/testutil"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/appbuild"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/rootkey"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim/claimtest"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	hostapi "github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

func TestEnrol(t *testing.T) {
	// TestEnrol enrols a real node identity behind the deploy API, then renews
	// it.
	t.Run("a new node", func(t *testing.T) {
		dir := t.TempDir()
		public, private := testkeys.DeployKey(t, filepath.Join(dir, "credentials"))
		// The host: a new node, with an empty release store, no settings, and
		// a key it has just made.
		store, node := newStore(t, dir)
		var configured []settings.Node
		agent := &fakeService{}
		keyring := bakedKeyring(t, testkeys.GiveKeyList(t, filepath.Join(dir, "credentials")))
		// The test enrols the node more often than a key may in a minute.
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates, Relaxed: func() bool { return true },
			Configure: func(node settings.Node) error {
				configured = append(configured, node)
				return nil
			},
			Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
				New: func(string, string) hostapi.Service { return agent }}}
		serveNode(t, node, api, keyring.Client)
		const address = "127.0.0.1:44678"

		app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{"test": {Address: address, Name: "node-a", HTTPS: "shop.example.com"}}}
		options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}
		asked := answers(t)

		// A host that cannot be verified is not enrolled on a wrong fingerprint,
		// and with no terminal it needs one.
		// A host is enrolled one at a time, so it must be named.
		err := runEnrol(dir, app, hosts.Options{Timeout: 10 * time.Second}, enrolOptions{fingerprint: node.Fingerprint()})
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
		// takes its settings: the app, and the public name it serves.
		err = runEnrol(dir, app, options, enrolOptions{fingerprint: node.Fingerprint(), names: "node.example.com"})
		if err != nil || !node.Enrolled() {
			t.Fatalf("enrol: %v", err)
		}
		want := settings.Node{Schema: 1, App: "demo", Name: "node-a", HTTPS: "shop.example.com"}
		if len(configured) != 1 || !reflect.DeepEqual(configured[0], want) {
			t.Fatalf("settings applied: %+v", configured)
		}
		served, err := node.GetCertificate(nil)
		testutil.NoError(t, err)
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
		testutil.NoError(t, err)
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
		testutil.NoError(t, err)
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
		client, err := nodeclient.New(app, "test", false)
		testutil.NoError(t, err)
		defer client.Close()
		readStatus := func() nodeclient.Status {
			t.Helper()
			client.Close()
			var status nodeclient.Status
			testutil.NoError(t, client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status))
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
		testutil.NoError(t, client.Request(ctx, http.MethodGet, "/v1/identity", "", nil, &asks))
		request, err := nodecert.ParseRequest(asks.Request)
		testutil.NoError(t, err)
		age := func() *x509.Certificate {
			t.Helper()
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "127.0.0.1"},
				NotBefore: time.Now().AddDate(0, 0, -300), NotAfter: time.Now().AddDate(0, 0, 65),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true, IPAddresses: fresh.IPAddresses, DNSNames: fresh.DNSNames,
			}, deploykey.IssuerCertificate(public), request.PublicKey, private)
			testutil.NoError(t, err)
			testutil.NoError(t, node.Install(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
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
		serviceDir, service := serviceFolder(t, app.Secrets, app.Hosts)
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
	})
	// TestClaimEnrol claims a node from an image with no roots, with the code on
	// its console, and enrols it.
	t.Run("claim", func(t *testing.T) {
		iterations := claim.Iterations
		claim.Iterations = 1
		t.Cleanup(func() { claim.Iterations = iterations })
		dir := t.TempDir()
		secrets := filepath.Join(dir, "credentials")
		testkeys.DeployKey(t, secrets)
		testkeys.GiveKeyList(t, secrets)

		// The node holds no roots, and shows its code on the console.
		store, node := newStore(t, dir)
		keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
		testutil.NoError(t, err)
		authority := claimtest.Init{Fingerprint: node.Fingerprint()}
		var configured []settings.Node
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates,
			Configure: func(node settings.Node) error {
				configured = append(configured, node)
				return nil
			}}
		api.Claim, err = hostapi.DelegatedClaim(authority.Fingerprint, authority.Offer, authority.Take)
		testutil.NoError(t, err)
		serveNode(t, node, api, api.AllowClient)
		originalAskLine := passphrase.AskLine
		t.Cleanup(func() { passphrase.AskLine = originalAskLine })
		passphrase.AskLine = func(string) (string, error) {
			t.Fatal("ghost asked to compare fingerprints when claiming with a code")
			return "", nil
		}

		app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", Name: "node-a", HTTPS: "shop.example.com"}}}
		options := hosts.Options{Host: "test", Timeout: 10 * time.Second, JSON: true}

		// An IP-only configuration must fail before the claim is consumed.
		target := app.Hosts["test"]
		app.Hosts["test"] = config.Host{Address: target.Address}
		err = runEnrol(dir, app, options, enrolOptions{code: authority.Code})
		if exit.Code(err) != exit.CodeUsage || !strings.Contains(err.Error(), "hostname") || keyring.HasRoots() {
			t.Fatalf("enrol without public hostname: %v, claimed %t", err, keyring.HasRoots())
		}
		app.Hosts["test"] = target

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
		code := authority.Code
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
		testutil.NoError(t, err)
		if api.AllowClient(stranger.Public().(ed25519.PublicKey)) == nil {
			t.Fatal("a claimed node took a client in no list")
		}
	})
	// A helper is deployed as a service is: to a store of its own, with no
	// config and none of the node's settings.
	t.Run("helper", func(t *testing.T) {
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
	})
	// TestGiveKeyList gives a node that trusts only a deploy key the
	// operator's roots and key list with ghost enrol, and a newer version of the
	// list with a deploy.
	t.Run("key list", func(t *testing.T) {
		dir := t.TempDir()
		secrets := filepath.Join(dir, "credentials")
		public, _ := testkeys.DeployKey(t, secrets)
		testutil.NoError(t, os.WriteFile(signing.Path(secrets)+".pub", []byte(keys.Ed25519Key(public).String()+"\n"), 0644))

		store, node := newStore(t, dir)
		keyring, err := keys.NewKeyring([]ed25519.PublicKey{public}, nil, func(data []byte) error {
			return hostapi.WriteFileSynced(store, "keys.json", data)
		})
		testutil.NoError(t, err)
		api := &hostapi.Server{Root: store, Keyring: keyring, Identity: node, Updates: noUpdates,
			Configure: func(settings.Node) error { return nil },
			Services: &hostapi.Services{Root: filepath.Join(store, "services"), Keyring: keyring,
				New: func(string, string) hostapi.Service { return &fakeService{} }}}
		serveNode(t, node, api, keyring.Client)

		app := config.App{Name: "demo", Secrets: filepath.Join(dir, "credentials"),
			Hosts: map[string]config.Host{"test": {Address: "127.0.0.1:44678", Name: "node-a", HTTPS: "shop.example.com"}}}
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
		testutil.NoError(t, makeRoot(secrets, "root", &strings.Builder{}))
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
		testutil.NoError(t, addKey(secrets, ci.String(), keysOptions{label: "ci", scopes: "deploy", apps: "demo"}, &strings.Builder{}))
		client, err := nodeclient.New(app, "test", false)
		testutil.NoError(t, err)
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
	})
}
