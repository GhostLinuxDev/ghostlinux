// Package intent binds a signed activation to one host, nonce, release and config
// to prevent replay or substitution.
package intent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// Separate signatures by statement type because one key also signs manifests.
const (
	prefix            = "gohost deploy intent v1\n"
	certificatePrefix = "gohost node certificate v1\n"
	systemPrefix      = "gohost system update v1\n"
	restartPrefix     = "gohost restart v1\n"
)

// ComponentRelease binds both boot files to one signed manifest by hash and size.
// Nodes always upgrade the pair together.
const ComponentRelease = "release"

// Intent says what to activate. Every field is required, except as noted.
type Intent struct {
	Schema int `json:"schema"`
	// App is the name of the service the host runs.
	App string `json:"app"`
	// Kind prevents reusing app intents for services or helpers.
	Kind string `json:"kind,omitempty"`
	// Release is empty for removal.
	Release string `json:"release"`
	// Remove asks the host to stop a background service and delete it.
	Remove bool `json:"remove,omitempty"`
	// Config is ConfigHash of the config the release starts with.
	Config string `json:"config"`
	// Nonce binds the intent to one host and prevents replay.
	Nonce string `json:"nonce"`
	// Services must stay up for the settling period without a health path.
	HealthPath    string `json:"health_path"`
	HealthTimeout string `json:"health_timeout"`
	// Volume belongs to the host and persists across releases and rollbacks.
	// Empty means none.
	Volume string `json:"volume,omitempty"`
}

// Signed authenticates the exact bytes in Intent.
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

// Verify checks the signature. The caller checks host state.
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

// ConfigHash treats absent config as empty.
func ConfigHash(config []byte) string {
	sum := sha256.Sum256(config)
	return hex.EncodeToString(sum[:])
}

// Certificate authorizes both chain and settings. All fields are required.
type Certificate struct {
	Schema int `json:"schema"`
	// App is the name of the service the host runs.
	App string `json:"app"`
	// SHA256 is CertificateHash of the PEM chain to install.
	SHA256 string `json:"sha256"`
	// Nonce is the one-time value from the host's status.
	Nonce string `json:"nonce"`
	// Settings hashes the new settings or empty input to keep existing ones.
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

// VerifyCertificate checks the signature. The caller checks host state.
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

// System authorizes a boot pair and restart. All fields are required.
type System struct {
	Schema int `json:"schema"`
	// Component is ComponentRelease.
	Component string `json:"component"`
	// SHA256 and Size are the manifest's.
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

// VerifySystem checks the signature. The caller checks the file and host state.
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

// VerifyRestart checks the signature. The caller checks the host nonce.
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
