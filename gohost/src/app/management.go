//go:build linux

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/src/deploy"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/events"
	"github.com/ghostlinuxdev/ghostlinux/gohost/src/live"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/handshakes"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// deployDir holds the deploy public keys the image carries.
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

// loadDeployKeys reads the deploy public keys the image carries. Releases are
// checked against them before they start, so without them no release starts.
// They also say which clients may use the deploy API.
func loadDeployKeys() ([]ed25519.PublicKey, error) {
	key, err := os.ReadFile(deployDir + "deploy.pub")
	if err != nil {
		return nil, err
	}
	list, err := keys.ParseList(key)
	if err != nil {
		return nil, fmt.Errorf("deploy public keys: %w", err)
	}
	return list, nil
}

// startDeployAPI serves the deploy API from store, for the node's app, which
// has no name on a node with no settings yet, and for its background
// services. It calls listening once the port is open, before it serves.
func startDeployAPI(ctx context.Context, store *deploy.Server, apps *live.Apps, listening func()) error {
	if node == nil {
		return errors.New("the node has no identity to serve")
	}
	if len(store.Keys) == 0 {
		return errors.New("the image has no deploy public key")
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
	}
	deploykey.RequireClient(api.TLSConfig, store.Keys)
	listener, err := net.Listen("tcp4", ":44678")
	if err != nil {
		return err
	}
	log.Print("GoHost deploy: serving mTLS on port 44678")
	// Set before serving: only releases activated through this API revert.
	apps.Revert = store.Revert
	listening()
	go func() {
		if err := api.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("GoHost deploy: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		api.Close()
	}()
	return nil
}
