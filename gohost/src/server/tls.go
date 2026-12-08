package server

import (
	"crypto/tls"
	"log"
	"os"

	"golang.org/x/crypto/acme/autocert"
)

const tlsDir = "/run/private/tls"

// Certificates returns the Let's Encrypt certificate for host and for each
// of names, getting one when a client first asks for it. It runs in GoHost
// itself, which keeps the keys: the frontend asks it for each connection.
func Certificates(host string, names []string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(append([]string{host}, names...)...),
		Cache:      autocert.DirCache(tlsDir),
	}
	if os.Getenv("GOHOST_APP_DEBUG") != "1" {
		return manager.GetCertificate
	}
	probe, err := os.CreateTemp(tlsDir, ".write-check-")
	if err != nil {
		log.Printf("GoHost HTTPS: certificate cache is not writable: %v", err)
	} else {
		_ = probe.Close()
		if err := os.Remove(probe.Name()); err != nil {
			log.Printf("GoHost HTTPS: remove certificate cache write check: %v", err)
		} else {
			log.Print("GoHost HTTPS: certificate cache is writable")
		}
	}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		log.Printf("GoHost HTTPS: looking up certificate for %q", hello.ServerName)
		cert, err := manager.GetCertificate(hello)
		if err != nil {
			log.Printf("GoHost HTTPS: certificate lookup or issuance failed: %v", err)
		} else {
			log.Printf("GoHost HTTPS: certificate ready for %q", hello.ServerName)
		}
		return cert, err
	}
}
