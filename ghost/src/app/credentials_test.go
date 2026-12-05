package app

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientSet(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	set := ingressSet
	now := time.Now()
	made, err := set.create(secrets, now)
	if err != nil || !made {
		t.Fatalf("create = %v, %v, want a new set", made, err)
	}

	// The client's certificate and key load as an ingress proxy loads them.
	keyPath := filepath.Join(secrets, set.key)
	pair, err := tls.LoadX509KeyPair(filepath.Join(secrets, set.certificate), keyPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %v, want 0600", info.Mode().Perm())
	}
	err = privateDirectory(filepath.Dir(keyPath))
	if err != nil {
		t.Fatal(err)
	}

	// A host that trusts the CA accepts the certificate from a client, and
	// for nothing else.
	authority, err := readCertificate(filepath.Join(secrets, set.ca))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatalf("client certificate was not accepted: %v", err)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err == nil {
		t.Fatal("client certificate was accepted for a server")
	}
	if leaf.IsCA || !authority.IsCA || !authority.MaxPathLenZero {
		t.Fatal("the CA must sign only client certificates, and the client none")
	}
	want := now.AddDate(0, 0, clientCertificateDays)
	if leaf.NotAfter.Sub(want).Abs() > time.Minute {
		t.Fatalf("certificate expires %s, want about %s", leaf.NotAfter, want)
	}

	// A complete set is kept, with the same key.
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	made, err = set.create(secrets, now)
	if err != nil || made {
		t.Fatalf("second create = %v, %v, want the set kept", made, err)
	}
	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("an existing key was replaced")
	}

	// Part of a set is never completed with new files, which would not match.
	err = os.Remove(filepath.Join(secrets, set.ca))
	if err != nil {
		t.Fatal(err)
	}
	_, err = set.create(secrets, now)
	if err == nil || !strings.Contains(err.Error(), "only part of the set exists") {
		t.Fatalf("create with a missing CA: %v", err)
	}
}
