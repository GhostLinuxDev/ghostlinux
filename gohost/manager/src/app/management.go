//go:build linux

package app

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/live"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

// node is this node's TLS identity, or nil when it could not be loaded.
var node *identity.Node

// loadNodeIdentity reads the node's key from the boot disk, making it at
// first boot, and prints its fingerprint for ghost enrol to be checked
// against. The image carries no key. A node not yet enrolled serves a
// self-signed certificate, which ghost accepts only to enrol it.
func loadNodeIdentity() {
	loaded, err := identity.Load(filepath.Join(releaseMount, "identity"))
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

func failedHandshakes() any { return handshakes.Failed() }
