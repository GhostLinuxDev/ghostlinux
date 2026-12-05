package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// clientCertificateDays is how long a client certificate and its CA last.
// The CA's key is not kept, so the certificate cannot be renewed: a new set
// is made, and app nodes are enrolled again with the new CA.
const clientCertificateDays = 730

// clientSet is a CA that nodes are given and the one client certificate it
// signs, which a program uses to reach them.
type clientSet struct {
	// title describes the set in messages.
	title string
	// ca is the CA certificate's path in the secrets folder.
	ca string
	// certificate and key are the client's paths in the secrets folder.
	certificate, key   string
	caName, clientName string
}

// ingressSet is what an ingress proxy uses to reach app nodes.
var ingressSet = clientSet{
	title: "ingress", ca: "host/ingress-ca.pem",
	certificate: "ingress/client-cert.pem", key: "ingress/client-key.pem",
	caName: "GoHost ingress CA", clientName: "GoHost ingress client",
}

// makeCredentials creates the ingress set if it is missing from the secrets
// folder and leaves a complete one alone. It never replaces a file: to change
// the set, delete its three files first.
func makeCredentials(dir string, config appConfig) error {
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return err
	}
	// Show the folder as the user would type it from where they are.
	shown := secrets
	current, err := os.Getwd()
	if err == nil {
		relative, err := filepath.Rel(current, secrets)
		if err == nil {
			shown = relative
		}
	}
	made, err := ingressSet.create(secrets, time.Now())
	if err != nil {
		return fmt.Errorf("%s credentials: %w", ingressSet.title, err)
	}
	if !made {
		fmt.Printf("Kept the %s credentials in %s\n", ingressSet.title, shown)
		return nil
	}
	fmt.Printf("Created the %s credentials in %s, valid for %d days\n", ingressSet.title, shown, clientCertificateDays)
	fmt.Println("Enrol app nodes again and give the new certificate to the ingress proxy.")
	return nil
}

// create makes the set in secrets unless it is already there, and reports
// whether it made it. The CA's key is used once and never stored.
func (s clientSet) create(secrets string, now time.Time) (bool, error) {
	paths := []string{filepath.Join(secrets, s.ca), filepath.Join(secrets, s.certificate), filepath.Join(secrets, s.key)}
	present := 0
	for _, path := range paths {
		_, err := os.Lstat(path)
		if err == nil {
			present++
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	if present == len(paths) {
		return false, nil
	}
	if present != 0 {
		return false, fmt.Errorf("only part of the set exists. Delete %s, %s and %s from the secrets folder to make a new one", s.ca, s.certificate, s.key)
	}
	err := confirmIgnoredPath(paths[2])
	if err != nil {
		return false, err
	}
	directories := []string{secrets}
	for _, path := range paths {
		directories = append(directories, filepath.Dir(path))
	}
	for _, directory := range directories {
		err = os.MkdirAll(directory, 0700)
		if err != nil && !os.IsExist(err) {
			return false, err
		}
		err = privateDirectory(directory)
		if err != nil {
			return false, err
		}
	}
	ca, certificate, key, err := s.issue(now)
	if err != nil {
		return false, err
	}
	// The key goes first: a failure then leaves no CA for a node to trust.
	err = writeNewFile(paths[2], key, 0600)
	if err != nil {
		return false, err
	}
	err = writeNewFile(paths[1], certificate, 0644)
	if err != nil {
		return false, err
	}
	err = writeNewFile(paths[0], ca, 0644)
	if err != nil {
		return false, err
	}
	return true, nil
}

// issue returns a new CA certificate, a client certificate it signs and the
// client's key, all PEM encoded.
func (s clientSet) issue(now time.Time) (ca, certificate, key []byte, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	clientSerial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	notBefore, notAfter := now.Add(-time.Hour), now.AddDate(0, 0, clientCertificateDays)
	authority := &x509.Certificate{
		SerialNumber: caSerial,
		Subject:      pkix.Name{CommonName: s.caName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageCertSign,
		// It signs client certificates only, never another CA.
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	client := &x509.Certificate{
		SerialNumber:          clientSerial,
		Subject:               pkix.Name{CommonName: s.clientName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, client, authority, &clientKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}
