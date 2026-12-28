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
	"sync/atomic"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
)

const (
	keyFile  = "node-key.pem"
	certFile = "node-cert.pem"
)

// Node holds a node's key and the certificate it serves.
type Node struct {
	dir string
	key *ecdsa.PrivateKey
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
	node.key, err = loadKey(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, fmt.Errorf("node key: %w", err)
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

// loadKey reads the node's key, or makes and stores one.
func loadKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("not a PEM file")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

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
	// Avoid identifying GoHost to unauthenticated scanners.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "node"},
	}, n.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Install accepts only a valid leaf certificate for this node's fixed key.
func (n *Node) Install(chain []byte) error {
	certificate, err := pair(n.key, chain)
	if err != nil {
		return err
	}
	err = writeSynced(filepath.Join(n.dir, certFile), chain)
	if err != nil {
		return err
	}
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

func writeSynced(path string, data []byte) error {
	return storage.WriteFile(path, "."+filepath.Base(path)+"-*", data)
}
