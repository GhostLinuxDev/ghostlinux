package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/events"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
	"golang.org/x/crypto/acme/autocert"
)

const tlsDir = "/run/private/tls"

const (
	// failureEvery bounds how often a failure to get one name's
	// certificate is sent as an event. Each connection asks again, and
	// autocert tries again a minute after a failure.
	failureEvery = time.Hour
	// checkEvery is how often Watch checks the certificates' expiry.
	checkEvery = 24 * time.Hour
	// firstCheck is how long after boot Watch first checks, once the
	// proxy is serving.
	firstCheck = 5 * time.Minute
	// ExpiryWarning is how long before a certificate expires Watch warns.
	// autocert renews 30 days before, so a certificate this close to
	// expiry has failed to renew for over two weeks.
	ExpiryWarning = 14 * 24 * time.Hour
)

// Certificates returns the Let's Encrypt certificate for host and for each
// of names, getting one when a client first asks for it. It runs in GoHost
// itself, which keeps the keys: the proxy asks it for each connection. A
// failure to get one of these names' certificates is sent as an event, at
// most once an hour for each name.
func Certificates(host string, names []string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	allowed := append([]string{host}, names...)
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(allowed...),
		Cache:      autocert.DirCache(tlsDir),
	}
	debug := os.Getenv("GOHOST_APP_DEBUG") == "1"
	if debug {
		checkCacheWritable()
	}
	failures := ratelimit.New(1, failureEvery)
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if debug {
			log.Printf("GoHost HTTPS: looking up certificate for %q", hello.ServerName)
		}
		cert, err := manager.GetCertificate(hello)
		if err != nil {
			reportFailure(failures, allowed, hello.ServerName, err, time.Now())
		} else if debug {
			log.Printf("GoHost HTTPS: certificate ready for %q", hello.ServerName)
		}
		return cert, err
	}
}

// reportFailure sends an event for a failure to get the certificate for
// name, if it is one of the node's own names and none has been sent for it
// in the last hour. A scanner asks for names the node does not have, or
// none, and those are left out.
func reportFailure(failures *ratelimit.Limiter, allowed []string, name string, err error, now time.Time) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, name) }) {
		return false
	}
	if failures.Check(name, now) > 0 {
		return false
	}
	log.Printf("GoHost HTTPS: could not get a certificate for %q: %v", name, err)
	attributes := events.ErrorAttributes(err)
	for key, value := range events.Attributes(map[string]any{"name": name}) {
		attributes[key] = value
	}
	events.Send(events.Event{Level: events.LevelError, Event: "gohost.certificate_failed",
		Message: "Could not get a Let's Encrypt certificate", Attributes: attributes})
	return true
}

// Watch checks the certificate get returns for each of names a few minutes
// after it starts and then once a day, until ctx is done, and sends a
// warning event for one that expires within ExpiryWarning. A name whose
// certificate cannot be had is reported by get itself.
func Watch(ctx context.Context, get func(*tls.ClientHelloInfo) (*tls.Certificate, error), names []string) {
	wait := firstCheck
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = checkEvery
		for _, name := range names {
			cert, err := get(probe(name))
			if err != nil {
				continue
			}
			event, err := expiring(name, cert, time.Now())
			if err != nil {
				log.Printf("GoHost HTTPS: check the certificate for %q: %v", name, err)
				continue
			}
			if event != nil {
				log.Printf("GoHost HTTPS: %s", event.Message)
				events.Send(*event)
			}
		}
	}
}

// probe is a ClientHello for name from a client that supports ECDSA, as
// every browser does, so that autocert returns the certificate it serves to
// them rather than getting an RSA one.
func probe(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        name,
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		SupportedVersions: []uint16{tls.VersionTLS13},
	}
}

// expiring returns a warning event if the certificate for name expires
// within ExpiryWarning of now, and nil if it does not.
func expiring(name string, cert *tls.Certificate, now time.Time) (*events.Event, error) {
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return nil, errors.New("the certificate is empty")
		}
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	left := leaf.NotAfter.Sub(now)
	if left > ExpiryWarning {
		return nil, nil
	}
	days := int(left.Hours() / 24)
	level, message := events.LevelWarn, fmt.Sprintf("The certificate for %s expires in %d days and has not renewed", name, days)
	if left <= 0 {
		level, message = events.LevelError, fmt.Sprintf("The certificate for %s has expired", name)
	}
	return &events.Event{Level: level, Event: "gohost.certificate_expiring", Message: message,
		Attributes: events.Attributes(map[string]any{"name": name, "not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "days_left": days})}, nil
}

// checkCacheWritable logs whether GoHost can write the certificate cache.
func checkCacheWritable() {
	check, err := os.CreateTemp(tlsDir, ".write-check-")
	if err != nil {
		log.Printf("GoHost HTTPS: certificate cache is not writable: %v", err)
		return
	}
	_ = check.Close()
	err = os.Remove(check.Name())
	if err != nil {
		log.Printf("GoHost HTTPS: remove certificate cache write check: %v", err)
		return
	}
	log.Print("GoHost HTTPS: certificate cache is writable")
}
