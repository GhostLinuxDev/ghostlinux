// Package identity manages the node's TLS identity. Each node generates its own
// key on first boot and installs certificates without restarting.
package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	keyFile  = "node-key.pem"
	certFile = "node-cert.pem"
	// Keep the pending key alongside the active key until certification.
	nextKeyFile = "node-key-next.pem"
	// A pending certificate lets boot resume an interrupted key switch.
	nextCertFile = "node-cert-next.pem"
)

// Node holds a node's key and the certificate it serves.
type Node struct {
	dir string
	// mu guards key and next, which a rekey changes.
	mu  sync.Mutex
	key *ecdsa.PrivateKey
	// next is nil outside rekeying.
	next *ecdsa.PrivateKey
	// serving is the certificate handed to TLS clients.
	serving atomic.Pointer[tls.Certificate]
	// enrolled is set once the node serves a certificate signed for its key.
	enrolled atomic.Bool
}

// Load creates a key on first boot and self-signs until enrolment.
func Load(dir string) (*Node, error) {
	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, err
	}
	node := &Node{dir: dir}
	err = finishSwitch(dir)
	if err != nil {
		return nil, fmt.Errorf("node key: finish a rekey: %w", err)
	}
	node.key, err = loadKey(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, fmt.Errorf("node key: %w", err)
	}
	node.next, err = readKey(filepath.Join(dir, nextKeyFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("next node key: %w", err)
	}
	installed, err := os.ReadFile(filepath.Join(dir, certFile))
	if err == nil {
		certificate, err := pair(node.key, installed)
		if err == nil {
			node.serving.Store(certificate)
			node.enrolled.Store(true)
			return node, nil
		}
		// A damaged certificate must not stop the node being enrolled again.
	}
	selfSigned, err := node.selfSigned()
	if err != nil {
		return nil, err
	}
	node.serving.Store(selfSigned)
	return node, nil
}

// Resume interrupted installation. A pending certificate belongs to the pending
// key or, if that key already moved, the current key.
func finishSwitch(dir string) error {
	chain, err := os.ReadFile(filepath.Join(dir, nextCertFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	next, err := readKey(filepath.Join(dir, nextKeyFile))
	if err == nil {
		_, err = pair(next, chain)
		if err == nil {
			err = os.Rename(filepath.Join(dir, nextKeyFile), filepath.Join(dir, keyFile))
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// On mismatch, preserve the current identity for a later rekey.
		return os.Remove(filepath.Join(dir, nextCertFile))
	}
	current, err := readKey(filepath.Join(dir, keyFile))
	if err != nil {
		return err
	}
	_, err = pair(current, chain)
	if err != nil {
		return os.Remove(filepath.Join(dir, nextCertFile))
	}
	err = os.Rename(filepath.Join(dir, nextCertFile), filepath.Join(dir, certFile))
	if err != nil {
		return err
	}
	return syncDir(dir)
}

// readKey reads a PEM EC private key.
func readKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// loadKey reads the node's key, or makes and stores one.
func loadKey(path string) (*ecdsa.PrivateKey, error) {
	key, err := readKey(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	return makeKey(path)
}

// makeKey makes a node key and stores it at path.
func makeKey(path string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	err = writeSynced(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if err != nil {
		return nil, err
	}
	return key, nil
}

// GetCertificate supplies the current certificate to tls.Config.
func (n *Node) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return n.serving.Load(), nil
}

// Enrolled reports whether the node serves a certificate ghost installed.
func (n *Node) Enrolled() bool {
	return n.enrolled.Load()
}

// Fingerprint returns the value compared between the console and ghost.
func (n *Node) Fingerprint() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return Fingerprint(&n.key.PublicKey)
}

// Kind names the algorithm of the node's key, as ghost status shows it.
func (n *Node) Kind() string {
	return "ecdsa-p256"
}

// Certificate returns the certificate the node serves.
func (n *Node) Certificate() *x509.Certificate {
	return n.serving.Load().Leaf
}

// Fingerprint hashes the encoded public key with SHA-256 or returns "" on encoding
// failure.
func Fingerprint(public any) string {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Request proves key possession in PEM form. ghost chooses certificate names.
func (n *Node) Request() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return request(n.key)
}

// request returns a PEM certificate request for key.
func request(key *ecdsa.PrivateKey) ([]byte, error) {
	// Avoid identifying GoHost to unauthenticated scanners.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "node"},
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Rekey returns the pending key's fingerprint and certificate request, reusing
// that key until Install switches to it.
func (n *Node) Rekey() (string, []byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.next == nil {
		next, err := makeKey(filepath.Join(n.dir, nextKeyFile))
		if err != nil {
			return "", nil, err
		}
		n.next = next
	}
	encoded, err := request(n.next)
	if err != nil {
		return "", nil, err
	}
	return Fingerprint(&n.next.PublicKey), encoded, nil
}

// Install verifies the chain's leaf is current, non-CA and matches the active or
// pending key. Installing the pending key replaces the old key.
func (n *Node) Install(chain []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	certificate, err := pair(n.key, chain)
	if err == nil {
		err = writeSynced(filepath.Join(n.dir, certFile), chain)
		if err != nil {
			return err
		}
		n.serving.Store(certificate)
		n.enrolled.Store(true)
		return nil
	}
	if n.next == nil {
		return err
	}
	certificate, nextErr := pair(n.next, chain)
	if nextErr != nil {
		return err
	}
	// Stage the certificate first so finishSwitch can recover.
	err = writeSynced(filepath.Join(n.dir, nextCertFile), chain)
	if err != nil {
		return err
	}
	err = os.Rename(filepath.Join(n.dir, nextKeyFile), filepath.Join(n.dir, keyFile))
	if err != nil {
		return err
	}
	err = os.Rename(filepath.Join(n.dir, nextCertFile), filepath.Join(n.dir, certFile))
	if err != nil {
		return err
	}
	err = syncDir(n.dir)
	if err != nil {
		return err
	}
	n.key, n.next = n.next, nil
	n.serving.Store(certificate)
	n.enrolled.Store(true)
	return nil
}

// pair checks a PEM chain against key and returns it ready to serve.
func pair(key *ecdsa.PrivateKey, chain []byte) (*tls.Certificate, error) {
	certificate := &tls.Certificate{PrivateKey: key}
	for {
		var block *pem.Block
		block, chain = pem.Decode(chain)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certificate.Certificate = append(certificate.Certificate, block.Bytes)
		}
	}
	if len(certificate.Certificate) == 0 || len(bytes.TrimSpace(chain)) != 0 {
		return nil, errors.New("expected a PEM certificate chain")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !public.Equal(&key.PublicKey) {
		return nil, errors.New("certificate is not for this node's key")
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("certificate is a CA or is not valid now")
	}
	certificate.Leaf = leaf
	return certificate, nil
}

// Before enrolment, trust the self-signed certificate only by fingerprint.
func (n *Node) selfSigned() (*tls.Certificate, error) {
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &n.key.PublicKey, n.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: n.key, Leaf: leaf}, nil
}

// writeSynced replaces path with data, readable by root only.
func writeSynced(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes the renames in dir durable.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
