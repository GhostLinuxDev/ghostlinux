//go:build linux

package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/live"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/proxyhost"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployDir holds the key list the image carries.
const deployDir = "/run/private/deploy/"

// node is this node's TLS identity, or nil when it could not be loaded.
var node *identity.Node

// nodeCertificate returns the node's own certificate for each connection,
// or nil when the node has no identity.
func nodeCertificate() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if node == nil {
		return nil
	}
	return node.GetCertificate
}

// loadNodeIdentity reads the node's key from the boot disk, making it at
// first boot, and prints its fingerprint for ghost enrol to be checked
// against. The image carries no key. A node not yet enrolled serves a
// self-signed certificate, which ghost accepts only to enrol it.
func loadNodeIdentity() {
	loaded, err := identity.Load(filepath.Join(bootdisk.Root, "identity"))
	if err != nil {
		log.Printf("GoHost identity: %v", err)
		events.Send(events.Event{Level: events.LevelError, Event: "gohost.identity_failed",
			Message: "The node has no TLS identity", Attributes: events.ErrorAttributes(err)})
		return
	}
	node = loaded
	if node.Enrolled() {
		log.Printf("GoHost identity: node key %s, enrolled", node.Fingerprint())
		return
	}
	log.Printf("GoHost identity: node key %s, not enrolled. Run ghost enrol and check this fingerprint.", node.Fingerprint())
}

// imageList is the operator's signed key list, which the image carries so
// that a new node boots trusting its operator's roots.
const imageList = "keys.json"

// keyringFile holds the roots and key lists the node was given.
const keyringFile = "keys.json"

// loadKeyring returns what the node trusts: the key lists it holds on its
// boot disk, and the one its image carries. A new node takes the image's list
// and its roots as if ghost enrol had given them, and a node that holds the
// list already takes the image's version only if it is newer and signed by a
// root in the version it holds. A node whose stored lists cannot be read
// trusts nothing.
func loadKeyring() *keys.Keyring {
	save := func(data []byte) error {
		return deploy.WriteFileSynced(bootdisk.Root, keyringFile, data)
	}
	stored, err := os.ReadFile(filepath.Join(bootdisk.Root, keyringFile))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	var keyring *keys.Keyring
	if err == nil {
		keyring, err = keys.NewKeyring(nil, stored, save)
	}
	if err != nil {
		log.Printf("GoHost init: no key can be trusted: %v", err)
		events.Send(events.Event{Level: events.LevelError, Event: "gohost.keys_failed",
			Message: "The node's key lists cannot be read", Attributes: events.ErrorAttributes(err)})
		// A keyring with nothing stored cannot fail.
		keyring, _ = keys.NewKeyring(nil, nil, save)
		return keyring
	}
	err = takeImageList(keyring)
	if err != nil {
		log.Printf("GoHost init: the image's key list: %v", err)
		events.Send(events.Event{Level: events.LevelError, Event: "gohost.image_keys_failed",
			Message: "The key list the image carries was not taken", Attributes: events.ErrorAttributes(err)})
	}
	versions := keyring.Versions()
	if len(versions) == 0 {
		log.Printf("GoHost init: no key list, so the node waits to be claimed with the code on its console")
		return keyring
	}
	for name, version := range versions {
		log.Printf("GoHost init: trusting version %d of the %s key list", version, name)
	}
	return keyring
}

// takeImageList gives keyring the key list the image carries.
func takeImageList(keyring *keys.Keyring) error {
	data, err := os.ReadFile(deployDir + imageList)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var envelope keys.Envelope
	err = json.Unmarshal(data, &envelope)
	if err != nil {
		return err
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		return err
	}
	list, err := keys.AcceptFirst(envelope, roots, time.Time{})
	if err != nil {
		return err
	}
	if _, held := keyring.Versions()[list.Name]; !held {
		_, err = keyring.Install(keys.OperatorScopes, roots, envelope)
		if err != nil {
			return err
		}
		log.Printf("GoHost init: took version %d of the %s key list, and its roots, from the image", list.Version, list.Name)
		return nil
	}
	if keyring.Versions()[list.Name] >= list.Version {
		return nil
	}
	_, _, err = keyring.Update(envelope)
	if err != nil {
		return err
	}
	log.Printf("GoHost init: took version %d of the %s key list from the image", list.Version, list.Name)
	return nil
}

// newClaim returns the claim code of a node that holds no roots, which it
// prints on the console alone: it is all it takes to claim the node, so it
// goes neither to the logs status reports nor to a log URL. It returns nil
// for a node that holds roots, or has no identity to be claimed by.
func newClaim(keyring *keys.Keyring, console io.Writer) *deploy.Claim {
	if keyring.HasRoots() || node == nil {
		return nil
	}
	claim, err := deploy.NewClaim(node.Fingerprint(), func(code string) {
		fmt.Fprintf(console, "GoHost claim: claim code %s. Claim this node with:\n  ghost enrol --host <host> --code %s\n", code, code)
	})
	if err != nil {
		log.Printf("GoHost claim: no claim code: %v", err)
		return nil
	}
	log.Print("GoHost claim: this node holds no roots: the console shows the code to claim it with")
	return claim
}

// relaxedLimits reports whether the node's settings lift the deploy API's
// limits on each address and key, as the checks' do.
func relaxedLimits() bool {
	node := nodeSettings.Load()
	return node != nil && node.RelaxLimits
}

// deployAllowed returns whether an address may connect to the deploy API: if
// the node's settings list it in deploy_from, or list nothing, or a knock
// from ghost unlock let it in.
func deployAllowed(unlocks *deploy.Unlocks) func(netip.Addr) bool {
	return func(address netip.Addr) bool {
		node := nodeSettings.Load()
		return node == nil || node.DeployAllows(address) || unlocks.Allows(address)
	}
}

// settingsApp returns the app the node's settings name, or "" for none.
func settingsApp() string {
	node := nodeSettings.Load()
	if node == nil {
		return ""
	}
	return node.App
}

// reportUnlock logs and sends an event about an address ghost unlock let in.
func reportUnlock(address netip.Addr, key string, until time.Time) {
	log.Printf("GoHost deploy: key %s unlocked the deploy API for %s until %s", key, address, until.UTC().Format(time.RFC3339))
	events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.deploy_unlocked",
		Message:    "Let an address past deploy_from for a while, for a knock from ghost unlock",
		Attributes: events.Attributes(map[string]any{"remote": address.String(), "key": key, "until": until.UTC()})})
}

// reportDeployBan sends an event about an address banned from the deploy
// API, which the listener has logged.
func reportDeployBan(address string, bans uint64) {
	events.Send(events.Event{Level: events.LevelWarn, Event: "gohost.deploy_address_banned",
		Message:    "Banned an address whose TLS handshakes with the deploy API failed",
		Attributes: events.Attributes(map[string]any{"remote": address, "bans": bans})})
}

// startDeployAPI serves the deploy API from store, for the node's app, which
// has no name on a node with no settings yet, and for its background
// services. It calls listening once the port is open, before it serves.
func startDeployAPI(ctx context.Context, store *deploy.Server, apps *live.Apps, listening func()) error {
	if node == nil {
		return errors.New("the node has no identity to serve")
	}
	if store.Keyring == nil {
		return errors.New("the node has no keys to check clients with")
	}
	store.Identity = node
	api := &http.Server{
		Handler: store.Handler(),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, GetCertificate: node.GetCertificate,
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       45 * time.Second, WriteTimeout: 55 * time.Second,
		IdleTimeout: 30 * time.Second,
		ErrorLog:    handshakes.ErrorLog("deploy"),
		// ghost speaks HTTP/1.1, so the port offers nothing else.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	deploykey.RequireAllowedClient(api.TLSConfig, store.AllowClient)
	port, err := net.Listen("tcp4", ":44678")
	if err != nil {
		return err
	}
	// The listener makes the TLS handshakes, to know which clients hold a
	// key, and the server gets the connections that finished theirs.
	listener := deploy.LimitConnections(port)
	listener.TLS, listener.ErrorLog = api.TLSConfig, api.ErrorLog
	listener.Relaxed = relaxedLimits
	// ghost unlock knocks on the same port number over UDP.
	knocks, err := net.ListenPacket("udp4", ":44678")
	if err != nil {
		port.Close()
		return err
	}
	unlocks := deploy.NewUnlocks(store.Keyring, settingsApp)
	unlocks.Unlocked = reportUnlock
	listener.Allowed = deployAllowed(unlocks)
	go unlocks.Serve(knocks)
	listener.Banned = reportDeployBan
	store.Connections = func() any { return listener.Counts() }
	log.Print("GoHost deploy: serving mTLS on port 44678")
	// Set before serving: only releases activated through this API revert.
	apps.Revert = store.Revert
	listening()
	go func() {
		if err := api.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("GoHost deploy: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		api.Close()
		knocks.Close()
	}()
	return nil
}

// runningProxy is the node's proxy, once it has settings.
var runningProxy atomic.Pointer[proxyhost.Supervisor]

// failedHandshakes returns the handshakes that failed on each of the node's
// ports, for its status: the deploy API's, which GoHost serves, and the
// proxy's.
func failedHandshakes() any {
	failed := handshakes.Failed()
	running := runningProxy.Load()
	if running != nil {
		maps.Copy(failed, running.Handshakes())
	}
	return failed
}
