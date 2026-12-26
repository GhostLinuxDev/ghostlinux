package deploy

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// Identity is a node's TLS identity, as the deploy API uses it.
type Identity interface {
	// Enrolled reports whether the node serves a certificate ghost installed.
	Enrolled() bool
	// Fingerprint identifies the node's public key.
	Fingerprint() string
	// Kind names the algorithm of the node's key.
	Kind() string
	// Certificate returns the certificate the node serves.
	Certificate() *x509.Certificate
	// Request returns a PEM certificate request for the node's key.
	Request() ([]byte, error)
	// Rekey makes the key the node switches to once a certificate for it is
	// installed, and returns its fingerprint and a PEM request for it.
	Rekey() (string, []byte, error)
	// Install checks a PEM certificate chain, for the node's key or the one
	// Rekey made, and starts serving it.
	Install(chain []byte) error
}

// nodeTrust is what a node's status says about the keys it trusts and the
// one it is: the roots of each list it holds, its own key, and the deploy
// key in its lists that signed its certificate.
type nodeTrust struct {
	Lists       []keys.TrustedRoots `json:"lists,omitempty"`
	NodeKey     string              `json:"node_key,omitempty"`
	NodeKeyKind string              `json:"node_key_kind,omitempty"`
	// CertificateSigner is the fingerprint of the deploy key that signed the
	// node's certificate, or "unknown" when no key in its lists did, as for a
	// key since removed. It is empty for a node not enrolled.
	CertificateSigner string `json:"certificate_signer,omitempty"`
}

// trust returns what the node's status says it trusts.
func (s *Server) trust() nodeTrust {
	trust := nodeTrust{Lists: s.keyring().Roots()}
	if s.Identity == nil {
		return trust
	}
	trust.NodeKey, trust.NodeKeyKind = s.Identity.Fingerprint(), s.Identity.Kind()
	if !s.Identity.Enrolled() {
		return trust
	}
	trust.CertificateSigner = "unknown"
	certificate := s.Identity.Certificate()
	for _, key := range s.keyring().Keys(keys.ScopeEnrol, "") {
		if certificate != nil && deploykey.SignedBy(certificate, key) {
			trust.CertificateSigner = keys.Ed25519Key(key).Fingerprint()
			break
		}
	}
	return trust
}

// rekey has the node make the key it will switch to, for ghost enrol --rekey,
// and returns a certificate request for it. It needs a client that may enrol.
// The node goes on with its own key until PUT /v1/identity installs a
// certificate for the new one, which needs a statement signed as for any
// certificate.
func (s *Server) rekey(w http.ResponseWriter, r *http.Request) {
	if s.Identity == nil {
		fail(w, 404, "identity", "this host has no identity of its own")
		return
	}
	err := s.requireClient(r, keys.ScopeEnrol)
	if err != nil {
		fail(w, 403, "key", err.Error())
		return
	}
	if !s.Identity.Enrolled() {
		fail(w, 409, "identity", "this host is not enrolled: run ghost enrol without --rekey")
		return
	}
	fingerprint, request, err := s.Identity.Rekey()
	if err != nil {
		log.Printf("GoHost deploy: make the next node key: %v", err)
		fail(w, 500, "identity", "could not make the next node key")
		return
	}
	log.Printf("GoHost deploy: made the next node key %s, which the node takes once ghost installs a certificate for it", fingerprint)
	writeJSON(w, 200, map[string]any{"fingerprint": fingerprint, "request": string(request)})
}

// maxCertificateChain bounds an identity request. A chain is a few kilobytes.
const maxCertificateChain = 64 << 10

// identity returns what ghost needs to sign a certificate for this node.
func (s *Server) identity(w http.ResponseWriter, r *http.Request) {
	if s.Identity == nil {
		fail(w, 404, "identity", "this host has no identity of its own")
		return
	}
	request, err := s.Identity.Request()
	if err != nil {
		fail(w, 500, "identity", "could not make a certificate request")
		return
	}
	writeJSON(w, 200, map[string]any{
		"enrolled": s.Identity.Enrolled(), "fingerprint": s.Identity.Fingerprint(), "request": string(request),
	})
}

// SettingsFile is where a node keeps its settings, in the release store.
const SettingsFile = "node.json"

// putIdentity installs a certificate for the node's key, and the node
// settings sent with it. It needs a statement signed with the deploy key,
// naming the chain, the settings and the host's one-time value, so a captured
// statement cannot be replayed or sent to another host.
//
// A node with no settings takes its app from the first ones it is sent. From
// then on the app is fixed, and other settings that change are stored for the
// next restart.
func (s *Server) putIdentity(w http.ResponseWriter, r *http.Request) {
	if s.Identity == nil {
		fail(w, 404, "identity", "this host has no identity of its own")
		return
	}
	var request struct {
		Certificate string `json:"certificate"`
		// Settings are the encoded node settings, or empty to keep what the
		// node has.
		Settings []byte `json:"settings,omitempty"`
		// Force takes settings whose deploy_from leaves out the address
		// they came from.
		Force bool `json:"force,omitempty"`
		intent.Signed
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCertificateChain+2*settings.MaxSize)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		fail(w, 400, "identity", "expected a certificate and a signed statement")
		return
	}
	statement, err := s.verifyCertificate(request.Signed)
	if err != nil {
		fail(w, 403, "statement", err.Error())
		return
	}
	if statement.SHA256 != intent.CertificateHash([]byte(request.Certificate)) || statement.Settings != intent.ConfigHash(request.Settings) {
		fail(w, 403, "statement", "certificate statement names another certificate or other settings")
		return
	}
	var node settings.Node
	if len(request.Settings) != 0 {
		node, err = settings.Parse(request.Settings)
		if err != nil {
			fail(w, 400, "settings", err.Error())
			return
		}
		if !request.Force && !deployAllows(node, r.RemoteAddr) {
			fail(w, 409, "deploy_from", "the settings' deploy_from leaves out "+r.RemoteAddr+", where this request came from, so the node would refuse your next connection: add your address, or run ghost enrol with --force")
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	app := s.App
	switch {
	case app == "" && len(request.Settings) == 0:
		failNotSetUp(w)
		return
	case app == "":
		app = node.App
	case len(request.Settings) != 0 && node.App != app:
		fail(w, 409, "app", "this node runs "+app+"; a node changes app by being wiped with a new image")
		return
	}
	if statement.App != app {
		fail(w, 403, "statement", "certificate statement names another app")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "certificate statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	before := s.Identity.Fingerprint()
	err = s.Identity.Install([]byte(request.Certificate))
	if err != nil {
		fail(w, 400, "identity", err.Error())
		return
	}
	if after := s.Identity.Fingerprint(); after != before {
		log.Printf("GoHost deploy: switched to node key %s, and deleted key %s", after, before)
	}
	log.Print("GoHost deploy: installed a new node certificate")
	outcome := "kept"
	if len(request.Settings) != 0 {
		outcome, err = s.takeSettings(request.Settings, node)
		if err != nil {
			log.Printf("GoHost deploy: node settings: %v", err)
			fail(w, 500, "settings", "the certificate was installed, but the settings were not: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]string{"settings": outcome})
}

// deployAllows reports whether node's deploy_from allows remote, a request's
// remote address.
func deployAllows(node settings.Node, remote string) bool {
	if len(node.DeployFrom) == 0 {
		return true
	}
	address, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	return node.DeployAllows(address.Addr())
}

// takeSettings stores a node's settings and reports what became of them:
// "applied" for a node's first settings, which take effect at once, "stored"
// for a change that waits for the next restart, and "unchanged". The caller
// holds mu.
func (s *Server) takeSettings(data []byte, node settings.Node) (string, error) {
	current, err := os.ReadFile(filepath.Join(s.Root, SettingsFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if s.App != "" && bytes.Equal(current, data) {
		return "unchanged", nil
	}
	err = WriteFileSynced(s.Root, SettingsFile, data)
	if err != nil {
		return "", err
	}
	if s.App != "" {
		log.Print("GoHost deploy: stored new node settings for the next restart")
		return "stored", nil
	}
	if s.Configure != nil {
		err = s.Configure(node)
		if err != nil {
			return "", err
		}
	}
	s.App = node.App
	log.Printf("GoHost deploy: this node now runs %s", node.App)
	// What a new node lacks now is a release. One that lost its settings
	// may still hold releases, which nothing has started.
	if s.running == "" {
		id, err := Selected(s.Root)
		if err == nil {
			err = errors.New("release " + id + " has not been started; restart the node or deploy")
		}
		s.startupError = err.Error()
		s.result = activation{SHA256: id, State: "unavailable", Error: s.startupError}
	}
	return "applied", nil
}

// verifyCertificate returns the statement if one of the host's keys signed it.
func (s *Server) verifyCertificate(request intent.Signed) (intent.Certificate, error) {
	err := errors.New("this host has no deploy public key")
	for _, key := range s.signers(keys.ScopeEnrol, "") {
		var statement intent.Certificate
		statement, err = request.VerifyCertificate(key)
		if err == nil {
			return statement, nil
		}
	}
	return intent.Certificate{}, err
}
