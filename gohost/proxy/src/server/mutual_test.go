package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"
	"time"
)

// authority is a test CA.
type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
}

func newAuthority(t *testing.T, name string) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue returns a certificate and key signed by the CA, as PEM.
func (a *authority) issue(t *testing.T, name string, usage x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestAppNodeAcceptsOnlyIngress(t *testing.T) {
	hosts, ingress, other := newAuthority(t, "hosts"), newAuthority(t, "ingress"), newAuthority(t, "other")
	nodeCert, nodeKey := hosts.issue(t, "node.test", x509.ExtKeyUsageServerAuth)
	pair, err := tls.X509KeyPair(nodeCert, nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }
	server, err := SetupMutual(certificate, ingress.pem, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(hosts.certificate)

	client := func(ca *authority) []tls.Certificate {
		certPEM, keyPEM := ca.issue(t, "ingress", x509.ExtKeyUsageClientAuth)
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return []tls.Certificate{pair}
	}
	for _, test := range []struct {
		name         string
		certificates []tls.Certificate
		accepted     bool
	}{
		{"the ingress identity", client(ingress), true},
		{"no certificate", nil, false},
		{"a certificate from another CA", client(other), false},
		{"a host certificate", client(hosts), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			near, far := net.Pipe()
			defer near.Close()
			defer far.Close()
			go func() {
				conn := tls.Client(far, &tls.Config{ServerName: "node.test", RootCAs: roots, Certificates: test.certificates})
				// A refused client learns of it only after its own handshake.
				_ = conn.Handshake()
				_, _ = conn.Read(make([]byte, 1))
			}()
			err := tls.Server(near, server.TLSConfig).Handshake()
			if test.accepted != (err == nil) {
				t.Fatalf("accepted %v, handshake error: %v", err == nil, err)
			}
		})
	}

	_, err = SetupMutual(certificate, []byte("no certificate"), http.NotFoundHandler())
	if err == nil {
		t.Fatal("accepted an ingress CA without a certificate")
	}
}

// An app node passes on the client that ingress describes. A node facing the
// internet itself ignores what the client claims.
func TestForwardedHeaders(t *testing.T) {
	for _, test := range []struct {
		fromIngress bool
		want        string
	}{
		{true, "203.0.113.9"},
		{false, "192.0.2.1"},
	} {
		in := httptest.NewRequest(http.MethodGet, "https://app.test/", nil)
		in.Header.Set("X-Forwarded-For", "203.0.113.9")
		out := in.Clone(in.Context())
		out.Header.Del("X-Forwarded-For")
		Proxy("127.0.0.1:1", test.fromIngress).Rewrite(&httputil.ProxyRequest{In: in, Out: out})
		got := out.Header.Get("X-Forwarded-For")
		if got != test.want {
			t.Errorf("from ingress %v: X-Forwarded-For = %q, want %q", test.fromIngress, got, test.want)
		}
	}
}
