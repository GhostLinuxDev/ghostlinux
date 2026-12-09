package app

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// nodeCertificateDays is how long a node's certificate lasts. ghost enrol
// renews it, and so does ghost deploy once it is past half its life.
const nodeCertificateDays = 365

// A hostCA signs the certificates of nodes. Its key stays on the developer's
// machine, sealed with a passphrase, and is in no image.
type hostCA struct {
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
}

func hostCAPaths(secrets string) (key, certificate string) {
	dir := filepath.Join(secrets, "host-ca")
	return filepath.Join(dir, "ca-key"), filepath.Join(dir, "ca-cert.pem")
}

// loadHostCA returns the host CA in secrets, asking for its passphrase. It
// reports false when there is none yet.
func loadHostCA(secrets string) (*hostCA, bool, error) {
	keyPath, certPath := hostCAPaths(secrets)
	info, err := os.Lstat(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	err = confirmIgnoredPath(keyPath)
	if err != nil {
		return nil, true, err
	}
	for _, directory := range []string{secrets, filepath.Dir(keyPath)} {
		err = privateDirectory(directory)
		if err != nil {
			return nil, true, err
		}
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&^0600 != 0 {
		return nil, true, fmt.Errorf("%s must be a regular file with mode 0600 or tighter", keyPath)
	}
	sealed, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, true, err
	}
	certificate, err := readCertificate(certPath)
	if err != nil {
		return nil, true, err
	}
	raw, err := hostCAKey.open(sealed)
	if err != nil {
		return nil, true, err
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, true, fmt.Errorf("host CA key: %w", err)
	}
	public, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !public.Equal(&key.PublicKey) {
		return nil, true, fmt.Errorf("%s is not the certificate of the host CA key", certPath)
	}
	return &hostCA{key: key, certificate: certificate}, true, nil
}

// createHostCA makes a host CA sealed with passphrase and returns it.
func createHostCA(secrets, passphrase string) (*hostCA, error) {
	keyPath, certPath := hostCAPaths(secrets)
	err := confirmIgnoredPath(keyPath)
	if err != nil {
		return nil, err
	}
	for _, directory := range []string{secrets, filepath.Dir(keyPath)} {
		err = os.MkdirAll(directory, 0700)
		if err != nil && !os.IsExist(err) {
			return nil, err
		}
		err = privateDirectory(directory)
		if err != nil {
			return nil, err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	sealed, err := sealSeed(raw, passphrase)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "GoHost host CA"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageCertSign,
		// It signs node certificates only, never another CA.
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	err = writeNewFile(keyPath, sealed, 0600)
	if err != nil {
		return nil, err
	}
	err = writeNewFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	if err != nil {
		os.Remove(keyPath)
		return nil, err
	}
	return &hostCA{key: key, certificate: certificate}, nil
}

// issue signs a certificate for the key in a node's request, valid for the
// given names, which may be IP addresses or DNS names. It returns the
// certificate as PEM.
func (ca *hostCA) issue(request *x509.CertificateRequest, names []string) ([]byte, *x509.Certificate, error) {
	return issueNodeCertificate(request, names, ca.certificate, ca.key)
}

// issueNodeCertificate signs a certificate for the key in a node's request
// with signer, whose certificate or description is parent.
func issueNodeCertificate(request *x509.CertificateRequest, names []string, parent *x509.Certificate, signer crypto.Signer) ([]byte, *x509.Certificate, error) {
	err := request.CheckSignature()
	if err != nil {
		return nil, nil, fmt.Errorf("the node's certificate request is not signed by its key: %w", err)
	}
	if len(names) == 0 {
		return nil, nil, errors.New("a node certificate needs at least one name")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	// It starts an hour back, as ghost's other certificates do, so a peer
	// whose clock has drifted behind accepts one that was just issued.
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, nodeCertificateDays),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Never a CA: a node cannot sign for another.
		BasicConstraintsValid: true,
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, request.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), certificate, nil
}

// trustHostCA adds the host CA's certificate to the file ghost verifies hosts
// with, unless it is already there.
func trustHostCA(ca *hostCA, trustFile string) error {
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificate.Raw})
	existing, err := os.ReadFile(trustFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if bytes.Contains(existing, bytes.TrimSpace(encoded)) {
		return nil
	}
	if len(existing) != 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		existing = append(existing, '\n')
	}
	temporary := trustFile + ".new"
	err = os.WriteFile(temporary, append(existing, encoded...), 0600)
	if err != nil {
		return err
	}
	return os.Rename(temporary, trustFile)
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
