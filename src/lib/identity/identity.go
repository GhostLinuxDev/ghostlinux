// Package identity is a node's own TLS identity. The node makes its private
// key at first boot and keeps it on its boot disk, so the key is in no image
// and no other node holds it. ghost signs a certificate for the key, which
// the node starts serving without a restart.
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

// Load returns the identity kept in dir, creating the key at first boot. It
// serves the certificate ghost installed, or until there is one, a
// self-signed certificate for the node's key.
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
		certificate, err := node.pair(installed)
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

// Temporary returns an identity held in memory, for an image that boots
// without a disk. Its key is new at every boot, it serves a self-signed
// certificate, and it cannot be enrolled.
func Temporary() (*Node, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	node := &Node{key: key}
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

// GetCertificate serves the node's current certificate. Use it as a
// tls.Config's GetCertificate.
func (n *Node) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return n.serving.Load(), nil
}

// Enrolled reports whether the node serves a certificate ghost installed.
func (n *Node) Enrolled() bool {
	return n.enrolled.Load()
}

// Fingerprint identifies the node's public key. The node prints it on its
// console, and ghost shows the same value for the key a host presents.
func (n *Node) Fingerprint() string {
	return Fingerprint(&n.key.PublicKey)
}

// Fingerprint identifies a public key by the SHA-256 of its encoded form.
// It returns "" for a key that cannot be encoded.
func Fingerprint(public any) string {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Request returns a PEM certificate request for the node's key. The request
// proves the node holds the key. ghost chooses the names on the certificate.
func (n *Node) Request() ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "GoHost node"},
	}, n.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Install stores a PEM certificate chain for the node's key and starts
// serving it. It refuses a chain whose first certificate is for another key,
// is a CA, or is not valid now.
func (n *Node) Install(chain []byte) error {
	if n.dir == "" {
		return errors.New("this node keeps no identity, so it cannot be enrolled")
	}
	certificate, err := n.pair(chain)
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

// pair checks a PEM chain against the node's key and returns it ready to
// serve.
func (n *Node) pair(chain []byte) (*tls.Certificate, error) {
	certificate := &tls.Certificate{PrivateKey: n.key}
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
	if !ok || !public.Equal(&n.key.PublicKey) {
		return nil, errors.New("certificate is not for this node's key")
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("certificate is a CA or is not valid now")
	}
	certificate.Leaf = leaf
	return certificate, nil
}

// selfSigned returns a certificate for the node's key that no CA signed. A
// node serves it until ghost enrols it. A client can only trust it by
// checking the key's fingerprint.
func (n *Node) selfSigned() (*tls.Certificate, error) {
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "GoHost node, not enrolled"},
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
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
