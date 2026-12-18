package nodecert

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

// nodeRequest returns a certificate request from a new key, as a node sends.
func nodeRequest(t *testing.T) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request, key
}

// checkNode checks the certificates a node presents as Go does when ghost
// connects to name, trusting signers.
func checkNode(t *testing.T, presented []*x509.Certificate, signers []ed25519.PublicKey, name string) error {
	t.Helper()
	config, err := deploykey.NodeClient(signers, name)
	if err != nil {
		t.Fatal(err)
	}
	if config.InsecureSkipVerify || config.ServerName != name {
		t.Fatal("the config does not have Go check the node's certificate")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range presented[1:] {
		intermediates.AddCert(certificate)
	}
	_, err = presented[0].Verify(x509.VerifyOptions{Roots: config.RootCAs, Intermediates: intermediates, DNSName: name})
	return err
}

// TestNodeIssuer signs node certificates with the deploy key, and checks
// them as ghost does when it connects.
func TestNodeIssuer(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := Issuer{private}
	signers := []ed25519.PublicKey{public}
	request, _ := nodeRequest(t)
	chain, certificate, err := issuer.Issue(request, []string{"203.0.113.7", "node.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	chained := []*x509.Certificate{certificate}
	for _, name := range []string{"203.0.113.7", "node.example.com"} {
		err = checkNode(t, chained, signers, name)
		if err != nil {
			t.Errorf("certificate for %s: %v", name, err)
		}
	}
	err = checkNode(t, chained, signers, "203.0.113.8")
	if err == nil {
		t.Error("certificate is valid for another node's address")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = checkNode(t, chained, []ed25519.PublicKey{other}, "203.0.113.7")
	if err == nil {
		t.Error("a certificate is valid for a key that did not sign it")
	}
	lifetime := time.Until(certificate.NotAfter)
	if certificate.IsCA || lifetime > (Days+1)*24*time.Hour || lifetime < (Days-1)*24*time.Hour ||
		identity.Fingerprint(certificate.PublicKey) != identity.Fingerprint(request.PublicKey) {
		t.Fatalf("issued certificate: CA %v, lifetime %s", certificate.IsCA, lifetime)
	}
	// Nothing a scanner sees tells which deploy key signed it.
	if certificate.Issuer.String() != "CN=CA" || len(certificate.AuthorityKeyId) != 0 {
		t.Errorf("the certificate names its issuer %q, with key ID %x", certificate.Issuer, certificate.AuthorityKeyId)
	}
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("issued chain is not PEM")
	}

	// A node's certificate cannot sign for another node.
	_, nodeKey := nodeRequest(t)
	forged, _ := nodeRequest(t)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "forged"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"forged.test"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, certificate, forged.PublicKey, nodeKey)
	if err == nil {
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		err = checkNode(t, []*x509.Certificate{leaf, certificate}, signers, "forged.test")
		if err == nil {
			t.Error("a node certificate signed for another name")
		}
	}

	request.Signature[0] ^= 1
	_, _, err = issuer.Issue(request, []string{"203.0.113.7"})
	if err == nil {
		t.Error("issued for a request its key did not sign")
	}
	request.Signature[0] ^= 1
	_, _, err = issuer.Issue(request, nil)
	if err == nil {
		t.Error("issued a certificate with no names")
	}
}

func TestCertificateNames(t *testing.T) {
	current := &x509.Certificate{DNSNames: []string{"old.example.com"}, IPAddresses: []net.IP{net.ParseIP("10.0.2.110")}}
	for _, test := range []struct {
		name, address, extra string
		renewing             bool
		want                 string
	}{
		{"address only", "203.0.113.7:44678", "", false, "203.0.113.7"},
		{"extra names", "node.example.com:44678", " 10.0.2.110, node.example.com ,", false, "node.example.com 10.0.2.110"},
		{"renewal keeps names", "203.0.113.7:44678", "", true, "203.0.113.7 old.example.com 10.0.2.110"},
		{"first enrolment ignores what is served", "203.0.113.7:44678", "", false, "203.0.113.7"},
	} {
		names, err := certificateNames(test.address, test.extra, test.renewing, current)
		if err != nil || strings.Join(names, " ") != test.want {
			t.Errorf("%s: %q, %v", test.name, names, err)
		}
	}
	_, err := certificateNames("203.0.113.7:44678", "https://node", false, nil)
	if err == nil {
		t.Error("accepted a URL as a certificate name")
	}
}
