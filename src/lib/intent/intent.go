// Package intent is the signed statement that authorises one activation on
// one host. ghost signs it with the deploy key, and GoHost checks it
// before starting a release. An intent cannot be replayed or sent to another
// host, or used to start a release with another config.
package intent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// The prefixes keep a signature on one kind of statement from being accepted
// on another, or as a release manifest's, which the same key signs.
const (
	prefix            = "gohost deploy intent v1\n"
	certificatePrefix = "gohost node certificate v1\n"
	systemPrefix      = "gohost system update v1\n"
	restartPrefix     = "gohost restart v1\n"
)

// ComponentGoHost names the part of a node's system that is GoHost itself:
// the initramfs the node boots, which holds GoHost, the CA bundle and the
// deploy public keys.
const ComponentGoHost = "gohost"

// ComponentKernel names the Linux kernel the node boots. It is built with
// loadable modules off, so the one file is the whole kernel.
const ComponentKernel = "kernel"

// ComponentRelease names a project release: a kernel and an initramfs that
// the node boots together, sent with the release's signed manifest. A
// statement for it gives the manifest's SHA-256 and size.
const ComponentRelease = "release"

// Intent says what to activate. Every field is required, except as noted.
type Intent struct {
	Schema int `json:"schema"`
	// App is the name of the service the host runs.
	App string `json:"app"`
	// Kind is "service" for a background service and empty for the node's
	// HTTP app, so an intent for one cannot activate the other.
	Kind string `json:"kind,omitempty"`
	// Release is the ID of the release to activate. It is empty when Remove
	// is set.
	Release string `json:"release"`
	// Remove asks the host to stop a background service and delete it.
	Remove bool `json:"remove,omitempty"`
	// Config is ConfigHash of the config the release starts with.
	Config string `json:"config"`
	// Nonce is the one-time value from the host's status. It ties the intent
	// to that host and stops it being used twice.
	Nonce string `json:"nonce"`
	// HealthPath and HealthTimeout are the check the release must pass. A
	// background service has none: it must stay up for the host's settled
	// time.
	HealthPath    string `json:"health_path"`
	HealthTimeout string `json:"health_timeout"`
}

// Signed is an intent as sent to the host. The signature covers the exact
// bytes in Intent.
type Signed struct {
	Intent    []byte `json:"intent,omitempty"`
	Signature []byte `json:"signature,omitempty"`
}

// Sign returns the intent with a signature by key.
func Sign(key ed25519.PrivateKey, intent Intent) (Signed, error) {
	intent.Schema = 1
	data, err := json.Marshal(intent)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Intent: data, Signature: ed25519.Sign(key, signedBytes(prefix, data))}, nil
}

// Verify returns the intent if key signed it. The caller checks its fields
// against the host's own state.
func (s Signed) Verify(key ed25519.PublicKey) (Intent, error) {
	var intent Intent
	if len(key) != ed25519.PublicKeySize || len(s.Intent) == 0 || !ed25519.Verify(key, signedBytes(prefix, s.Intent), s.Signature) {
		return intent, errors.New("deploy intent is missing or its signature could not be verified")
	}
	err := json.Unmarshal(s.Intent, &intent)
	if err != nil || intent.Schema != 1 {
		return intent, errors.New("deploy intent is not a schema 1 intent")
	}
	return intent, nil
}

// ConfigHash identifies a service's config. A service with no config has the
// hash of an empty one.
func ConfigHash(config []byte) string {
	sum := sha256.Sum256(config)
	return hex.EncodeToString(sum[:])
}

// Certificate authorises a host to serve a new certificate for its own key,
// and to take the node settings sent with it. Every field is required.
type Certificate struct {
	Schema int `json:"schema"`
	// App is the name of the service the host runs.
	App string `json:"app"`
	// SHA256 is CertificateHash of the PEM chain to install.
	SHA256 string `json:"sha256"`
	// Nonce is the one-time value from the host's status.
	Nonce string `json:"nonce"`
	// Settings is ConfigHash of the node settings sent with the chain, or of
	// nothing when the host is to keep the settings it has.
	Settings string `json:"settings"`
}

// SignCertificate returns the statement with a signature by key.
func SignCertificate(key ed25519.PrivateKey, statement Certificate) (Signed, error) {
	statement.Schema = 1
	data, err := json.Marshal(statement)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Intent: data, Signature: ed25519.Sign(key, signedBytes(certificatePrefix, data))}, nil
}

// VerifyCertificate returns the statement if key signed it. The caller checks
// its fields against the host's own state.
func (s Signed) VerifyCertificate(key ed25519.PublicKey) (Certificate, error) {
	var statement Certificate
	if len(key) != ed25519.PublicKeySize || len(s.Intent) == 0 || !ed25519.Verify(key, signedBytes(certificatePrefix, s.Intent), s.Signature) {
		return statement, errors.New("certificate statement is missing or its signature could not be verified")
	}
	err := json.Unmarshal(s.Intent, &statement)
	if err != nil || statement.Schema != 1 {
		return statement, errors.New("certificate statement is not a schema 1 statement")
	}
	return statement, nil
}

// System authorises a host to replace part of its own system with the file
// sent beside it, and to restart. Every field is required.
type System struct {
	Schema int `json:"schema"`
	// Component is the part to replace: ComponentGoHost or ComponentKernel.
	Component string `json:"component"`
	// SHA256 and Size are the file's.
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Nonce is the one-time value from the host's status.
	Nonce string `json:"nonce"`
}

// SignSystem returns the statement with a signature by key.
func SignSystem(key ed25519.PrivateKey, statement System) (Signed, error) {
	statement.Schema = 1
	data, err := json.Marshal(statement)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Intent: data, Signature: ed25519.Sign(key, signedBytes(systemPrefix, data))}, nil
}

// VerifySystem returns the statement if key signed it. The caller checks its
// fields against the file and the host's own state.
func (s Signed) VerifySystem(key ed25519.PublicKey) (System, error) {
	var statement System
	if len(key) != ed25519.PublicKeySize || len(s.Intent) == 0 || !ed25519.Verify(key, signedBytes(systemPrefix, s.Intent), s.Signature) {
		return statement, errors.New("system update statement is missing or its signature could not be verified")
	}
	err := json.Unmarshal(s.Intent, &statement)
	if err != nil || statement.Schema != 1 {
		return statement, errors.New("system update statement is not a schema 1 statement")
	}
	return statement, nil
}

// Restart authorises a host to restart. Every field is required.
type Restart struct {
	Schema int `json:"schema"`
	// Nonce is the one-time value from the host's status.
	Nonce string `json:"nonce"`
}

// SignRestart returns the statement with a signature by key.
func SignRestart(key ed25519.PrivateKey, statement Restart) (Signed, error) {
	statement.Schema = 1
	data, err := json.Marshal(statement)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Intent: data, Signature: ed25519.Sign(key, signedBytes(restartPrefix, data))}, nil
}

// VerifyRestart returns the statement if key signed it. The caller checks
// its nonce against the host's own.
func (s Signed) VerifyRestart(key ed25519.PublicKey) (Restart, error) {
	var statement Restart
	if len(key) != ed25519.PublicKeySize || len(s.Intent) == 0 || !ed25519.Verify(key, signedBytes(restartPrefix, s.Intent), s.Signature) {
		return statement, errors.New("restart statement is missing or its signature could not be verified")
	}
	err := json.Unmarshal(s.Intent, &statement)
	if err != nil || statement.Schema != 1 {
		return statement, errors.New("restart statement is not a schema 1 statement")
	}
	return statement, nil
}

// CertificateHash identifies a PEM certificate chain.
func CertificateHash(chain []byte) string {
	return ConfigHash(chain)
}

func signedBytes(prefix string, statement []byte) []byte {
	return append([]byte(prefix), statement...)
}
