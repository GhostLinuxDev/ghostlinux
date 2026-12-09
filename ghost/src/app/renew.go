package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// clientWarningDays is how long before a client certificate expires ghost
// starts to warn. Replacing one means enrolling app nodes again, so it is early.
const clientWarningDays = 60

// renewalDue reports whether a host's certificate is past half its life,
// which is when ghost deploy renews it.
func renewalDue(certificate *x509.Certificate, now time.Time) bool {
	if certificate == nil {
		return false
	}
	life := certificate.NotAfter.Sub(certificate.NotBefore)
	return now.After(certificate.NotBefore.Add(life / 2))
}

// daysLeft is the number of whole days until a certificate expires.
func daysLeft(certificate *x509.Certificate, now time.Time) int {
	return int(certificate.NotAfter.Sub(now).Hours() / 24)
}

// A loadedCA is the host CA, or why it could not be loaded.
type loadedCA struct {
	ca  *hostCA
	err error
}

// renewalCAs holds the host CA of each secrets folder, so that a deploy to
// several hosts asks for its passphrase once, and once only if it is refused.
var renewalCAs = map[string]loadedCA{}

func renewalCA(secrets string) (*hostCA, error) {
	loaded, found := renewalCAs[secrets]
	if found {
		return loaded.ca, loaded.err
	}
	ca, exists, err := loadHostCA(secrets)
	if err == nil && !exists {
		err = errors.New("this machine has no host CA")
	}
	renewalCAs[secrets] = loadedCA{ca, err}
	return ca, err
}

// renew gives a host a new certificate during a deploy, once the one it
// serves is past half its life. A deploy matters more than a renewal, so a
// renewal that fails is reported and the deploy carries on. A renewal uses up
// the host's one-time value, so renew returns the host's status afterwards.
func (client *deployClient) renew(ctx context.Context, dir string, config appConfig, host string, status deployStatus, quiet bool) (deployStatus, error) {
	if !(renewalDue(client.peer, time.Now()) || client.reissueDue(dir, config)) || status.Nonce == "" {
		return status, nil
	}
	expires := client.peer.NotAfter
	certificate, err := client.renewCertificate(ctx, dir, config, host, status.Nonce)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not renew the certificate of %s, which expires on %s: %v\nRenew it with: ghost enrol --host %s\n",
			host, expires.Format("2 January 2006"), err, host)
	}

	// Connect again, to see the host serve the certificate and to read its
	// next one-time value.
	client.http.CloseIdleConnections()
	status = deployStatus{}
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return status, err
	}
	if certificate == nil {
		return status, nil
	}
	if client.peer == nil || !client.peer.Equal(certificate) {
		fmt.Fprintf(os.Stderr, "ghost: %s took a new certificate but is serving another\n", host)
		return status, nil
	}
	if !quiet {
		fmt.Printf("%s: renewed its certificate, now valid until %s\n", host, certificate.NotAfter.Format("2 January 2006"))
	}
	return status, nil
}

// renewCertificate signs a certificate with the names the host already has,
// and gives it to the host.
func (client *deployClient) renewCertificate(ctx context.Context, dir string, config appConfig, host, nonce string) (*x509.Certificate, error) {
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return nil, err
	}
	issuer, err := renewalIssuer(secrets)
	if err != nil {
		return nil, err
	}
	// A renewal leaves the node's settings as they are.
	_, _, certificate, _, err := client.installCertificate(ctx, secrets, config, issuer, config.Hosts[host].Address, "", nonce, "", nil)
	return certificate, err
}

// clientExpiryWarning returns what to tell the user about a client
// certificate that expires soon or has expired, or "" when it has longer.
func clientExpiryWarning(title string, certificate *x509.Certificate, now time.Time) string {
	left := daysLeft(certificate, now)
	if left >= clientWarningDays {
		return ""
	}
	when := fmt.Sprintf("expires in %d days, on %s", left, certificate.NotAfter.Format("2 January 2006"))
	if now.After(certificate.NotAfter) {
		when = "expired on " + certificate.NotAfter.Format("2 January 2006")
	}
	return fmt.Sprintf("ghost: the %s client certificate %s. It cannot be renewed: delete the %s credentials, run ghost credentials, enrol app nodes again and give the new certificate to the ingress proxy.",
		title, when, title)
}

// warnedClients are the client certificates this command has warned about.
var warnedClients = map[string]bool{}

// warnClientExpiry warns once in a command when the ingress client
// certificate is close to expiring. A missing one is no fault.
func warnClientExpiry(secrets string) {
	certificate, err := readCertificate(filepath.Join(secrets, ingressSet.certificate))
	if err != nil {
		return
	}
	warning := clientExpiryWarning(ingressSet.title, certificate, time.Now())
	if warning == "" || warnedClients[ingressSet.title] {
		return
	}
	warnedClients[ingressSet.title] = true
	fmt.Fprintln(os.Stderr, warning)
}
