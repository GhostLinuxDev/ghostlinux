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

// requestKey returns the public key of a PEM certificate request.
func requestKey(t *testing.T, encoded []byte) any {
	t.Helper()
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("no PEM request")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil {
		t.Fatalf("certificate request: %v", err)
	}
	return request.PublicKey
}

func TestRekey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	node, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca := newAuthority(t)
	old := node.Fingerprint()
	encoded, err := node.Request()
	if err != nil {
		t.Fatal(err)
	}
	err = node.Install(ca.sign(t, requestKey(t, encoded), nil))
	if err != nil {
		t.Fatal(err)
	}
	oldCertificate := node.Certificate()

	fingerprint, encoded, err := node.Rekey()
	if err != nil {
		t.Fatal(err)
	}
	nextKey := requestKey(t, encoded)
	if fingerprint == old || Fingerprint(nextKey) != fingerprint {
		t.Fatalf("rekey gave %s for a node with key %s", fingerprint, old)
	}
	// Until a certificate for the next key arrives, nothing changes.
	if node.Fingerprint() != old || !node.Certificate().Equal(oldCertificate) {
		t.Fatal("rekey changed the key the node serves")
	}
	// Asked again, or after a restart, the node offers the same next key.
	again, _, err := node.Rekey()
	if err != nil || again != fingerprint {
		t.Fatalf("second rekey: %s, %v", again, err)
	}
	restarted, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err = restarted.Rekey()
	if err != nil || again != fingerprint || restarted.Fingerprint() != old {
		t.Fatalf("rekey after a restart: %s, %v", again, err)
	}

	// A certificate for the old key still renews without switching.
	err = node.Install(ca.sign(t, requestKey(t, mustRequest(t, node)), nil))
	if err != nil || node.Fingerprint() != old {
		t.Fatalf("renew during a rekey: %v", err)
	}

	err = node.Install(ca.sign(t, nextKey, nil))
	if err != nil {
		t.Fatal(err)
	}
	if node.Fingerprint() != fingerprint || Fingerprint(node.Certificate().PublicKey) != fingerprint {
		t.Fatal("the node did not switch to its next key")
	}
	_, err = os.Stat(filepath.Join(dir, nextKeyFile))
	if !os.IsNotExist(err) {
		t.Fatalf("the next key file is left: %v", err)
	}
	after, err := Load(dir)
	if err != nil || after.Fingerprint() != fingerprint || !after.Enrolled() {
		t.Fatalf("after a restart: %v", err)
	}
	// The old key's certificate is now refused.
	err = after.Install(ca.sign(t, oldCertificate.PublicKey, nil))
	if err == nil {
		t.Fatal("a certificate for the old key was installed after the switch")
	}
}

func mustRequest(t *testing.T, node *Node) []byte {
	t.Helper()
	encoded, err := node.Request()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A restart part way through a switch finishes it.
func TestRekeyCutShort(t *testing.T) {
	for _, stage := range []string{"certificate written", "key moved"} {
		t.Run(stage, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "identity")
			node, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			ca := newAuthority(t)
			fingerprint, encoded, err := node.Rekey()
			if err != nil {
				t.Fatal(err)
			}
			err = os.WriteFile(filepath.Join(dir, nextCertFile), ca.sign(t, requestKey(t, encoded), nil), 0600)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "key moved" {
				err = os.Rename(filepath.Join(dir, nextKeyFile), filepath.Join(dir, keyFile))
				if err != nil {
					t.Fatal(err)
				}
			}
			restarted, err := Load(dir)
			if err != nil || restarted.Fingerprint() != fingerprint || !restarted.Enrolled() {
				t.Fatalf("after a restart: %v", err)
			}
			_, err = os.Stat(filepath.Join(dir, nextCertFile))
			if !os.IsNotExist(err) {
				t.Fatalf("the next certificate is left: %v", err)
			}
		})
	}
}
