package deploykey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
