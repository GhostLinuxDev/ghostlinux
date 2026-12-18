package deploykey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func clientCertificate(t *testing.T, key ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	certificate, err := ClientCertificate(key)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// handshake returns the server's verdict on a client with certificates.
func handshake(t *testing.T, keys []ed25519.PublicKey, certificates ...tls.Certificate) error {
	t.Helper()
	_, serverKey := newKey(t)
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCertificate(t, serverKey)}}
	RequireClient(config, keys)
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	deadline := time.Now().Add(5 * time.Second)
	near.SetDeadline(deadline)
	far.SetDeadline(deadline)
	client := tls.Client(near, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, Certificates: certificates})
	go func() {
		// Reading takes the server's session ticket or its alert, which
		// would otherwise block the pipe.
		client.Read(make([]byte, 1))
	}()
	return tls.Server(far, config).Handshake()
}

func TestRequireClient(t *testing.T) {
	currentPublic, current := newKey(t)
	nextPublic, next := newKey(t)
	_, stranger := newKey(t)
	keys := []ed25519.PublicKey{currentPublic, nextPublic}

	for name, key := range map[string]ed25519.PrivateKey{"current": current, "next": next} {
		err := handshake(t, keys, clientCertificate(t, key))
		if err != nil {
			t.Errorf("the %s key was refused: %v", name, err)
		}
	}
	err := handshake(t, keys, clientCertificate(t, stranger))
	if err == nil {
		t.Error("accepted an unknown key")
	}
	err = handshake(t, keys)
	if err == nil {
		t.Error("accepted a client with no certificate")
	}
	err = handshake(t, nil, clientCertificate(t, current))
	if err == nil {
		t.Error("a host with no keys accepted a client")
	}

	// Copying the public certificate is not enough without the private key.
	copied := clientCertificate(t, current)
	copied.PrivateKey = stranger
	err = handshake(t, keys, copied)
	if err == nil {
		t.Error("accepted a copied certificate without its key")
	}

	// A certificate naming an accepted key's holder, with another kind of key.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &other.PublicKey, other)
	if err != nil {
		t.Fatal(err)
	}
	err = handshake(t, keys, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: other})
	if err == nil {
		t.Error("accepted a key that is not Ed25519")
	}
}

// Go accepts a node when a trusted deploy key signed its certificate, and
// refuses any other. Verify is what a TLS client calls in its handshake.
func TestNodeClient(t *testing.T) {
	public, private := newKey(t)
	other, _ := newKey(t)
	nodePublic, _ := newKey(t)
	now := time.Now()
	issuer := IssuerCertificate(public)
	issue := func(until time.Time, usage x509.ExtKeyUsage) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "203.0.113.7"},
			NotBefore: now.AddDate(0, 0, -300), NotAfter: until,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("203.0.113.7")}, DNSNames: []string{"node.test"},
		}, issuer, nodePublic, private)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	later, server := now.AddDate(0, 0, 65), x509.ExtKeyUsageServerAuth
	valid := issue(later, server)
	for _, test := range []struct {
		what        string
		certificate *x509.Certificate
		signers     []ed25519.PublicKey
		name        string
		accepted    bool
	}{
		{"an address", valid, []ed25519.PublicKey{public}, "203.0.113.7", true},
		{"a DNS name", valid, []ed25519.PublicKey{public}, "node.test", true},
		{"the second of two signers", valid, []ed25519.PublicKey{other, public}, "203.0.113.7", true},
		{"another address", valid, []ed25519.PublicKey{public}, "203.0.113.8", false},
		{"another signer", valid, []ed25519.PublicKey{other}, "203.0.113.7", false},
		{"no signers", valid, nil, "203.0.113.7", false},
		{"an expired certificate", issue(now.Add(-time.Minute), server), []ed25519.PublicKey{public}, "203.0.113.7", false},
		{"a client's certificate", issue(later, x509.ExtKeyUsageClientAuth), []ed25519.PublicKey{public}, "203.0.113.7", false},
	} {
		config, err := NodeClient(test.signers, test.name)
		if err != nil {
			t.Fatal(err)
		}
		if config.InsecureSkipVerify || config.ServerName != test.name {
			t.Fatal("the config does not have Go check the node's certificate")
		}
		_, err = test.certificate.Verify(x509.VerifyOptions{Roots: config.RootCAs, DNSName: config.ServerName})
		if (err == nil) != test.accepted {
			t.Errorf("%s: accepted %v, want %v: %v", test.what, err == nil, test.accepted, err)
		}
	}
}
