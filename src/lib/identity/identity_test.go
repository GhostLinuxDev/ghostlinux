package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// authority is a CA that signs node certificates in these tests.
type authority struct {
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{key, certificate}
}

// sign returns a PEM certificate for public, changed by adjust.
func (a authority) sign(t *testing.T, public any, adjust func(*x509.Certificate)) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"node.test"}, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if adjust != nil {
		adjust(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, public, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func serving(t *testing.T, node *Node) *x509.Certificate {
	t.Helper()
	certificate, err := node.GetCertificate(nil)
	if err != nil || certificate == nil || certificate.Leaf == nil {
		t.Fatalf("node serves no certificate: %v", err)
	}
	return certificate.Leaf
}

func TestNodeIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	node, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("node key file: %v, %v", info, err)
	}
	fingerprint := node.Fingerprint()
	if !strings.HasPrefix(fingerprint, "SHA256:") || node.Enrolled() {
		t.Fatalf("new node: fingerprint %q, enrolled %v", fingerprint, node.Enrolled())
	}
	// Until it is enrolled, the node serves its own key, signed by no one.
	first := serving(t, node)
	if Fingerprint(first.PublicKey) != fingerprint || first.IsCA {
		t.Fatal("a new node does not serve its own key")
	}

	// The request proves the node holds the key.
	encoded, err := node.Request()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil || Fingerprint(request.PublicKey) != fingerprint {
		t.Fatalf("certificate request: %v", err)
	}

	ca := newAuthority(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := ca.sign(t, request.PublicKey, nil)
	for name, chain := range map[string][]byte{
		"another key": ca.sign(t, &stranger.PublicKey, nil),
		"a CA":        ca.sign(t, request.PublicKey, func(c *x509.Certificate) { c.IsCA = true }),
		"expired":     ca.sign(t, request.PublicKey, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }),
		"not yet valid": ca.sign(t, request.PublicKey, func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Minute)
		}),
		"not PEM":       []byte("certificate"),
		"trailing data": append(append([]byte{}, good...), "extra"...),
		"empty":         nil,
	} {
		err := node.Install(chain)
		if err == nil || node.Enrolled() {
			t.Errorf("%s: installed", name)
		}
	}
	if serving(t, node) != first {
		t.Fatal("a refused certificate changed what the node serves")
	}

	// A good certificate is served at once, and after a restart.
	err = node.Install(good)
	if err != nil || !node.Enrolled() {
		t.Fatalf("install: %v", err)
	}
	leaf := serving(t, node)
	if leaf.Issuer.CommonName != "test CA" || leaf.DNSNames[0] != "node.test" {
		t.Fatalf("serving %+v after install", leaf.Subject)
	}
	again, err := Load(dir)
	if err != nil || !again.Enrolled() || again.Fingerprint() != fingerprint || !serving(t, again).Equal(leaf) {
		t.Fatalf("after a restart: %v", err)
	}

	// A damaged certificate leaves a node that can be enrolled again.
	err = os.WriteFile(filepath.Join(dir, certFile), []byte("damaged"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	damaged, err := Load(dir)
	if err != nil || damaged.Enrolled() || damaged.Fingerprint() != fingerprint {
		t.Fatalf("with a damaged certificate: %v", err)
	}
}

func TestTemporaryIdentity(t *testing.T) {
	node, err := Temporary()
	if err != nil {
		t.Fatal(err)
	}
	first := serving(t, node)
	if Fingerprint(first.PublicKey) != node.Fingerprint() || node.Enrolled() {
		t.Fatal("a temporary identity does not serve its own key, unenrolled")
	}
	other, err := Temporary()
	if err != nil {
		t.Fatal(err)
	}
	if other.Fingerprint() == node.Fingerprint() {
		t.Fatal("two temporary identities share a key")
	}
	// It has nowhere to keep a certificate.
	err = node.Install(newAuthority(t).sign(t, &node.key.PublicKey, nil))
	if err == nil || !strings.Contains(err.Error(), "cannot be enrolled") || node.Enrolled() {
		t.Fatalf("install on a temporary identity: %v", err)
	}
}
