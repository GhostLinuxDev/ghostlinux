package app

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
)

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

// renew gives a host a new certificate during a deploy, once the one it
// serves is past half its life. A deploy matters more than a renewal, so a
// renewal that fails is reported and the deploy carries on. A renewal uses up
// the host's one-time value, so renew returns the host's status afterwards.
func (client *deployClient) renew(ctx context.Context, dir string, app config.App, host string, status deployStatus, quiet bool) (deployStatus, error) {
	if !(renewalDue(client.peer, time.Now()) || client.reissueDue(dir, app)) {
		return status, nil
	}
	expires := client.peer.NotAfter
	certificate, err := client.renewCertificate(ctx, dir, app, host, status.Nonce)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not renew the certificate of %s, which expires on %s: %v\nRenew it with: ghost enrol --host %s\n",
			host, expires.Format("2 January 2006"), err, host)
	}

	// Connect again, to see the host serve the certificate and to read its
	// next one-time value.
	client.http.CloseIdleConnections()
	status, err = client.status(ctx)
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
func (client *deployClient) renewCertificate(ctx context.Context, dir string, app config.App, host, nonce string) (*x509.Certificate, error) {
	secrets, err := config.SecretsDir(dir, app)
	if err != nil {
		return nil, err
	}
	issuer, err := nodeIssuer(secrets)
	if err != nil {
		return nil, err
	}
	// A renewal leaves the node's settings as they are.
	_, _, certificate, _, err := client.installCertificate(ctx, secrets, app, issuer, app.Hosts[host].Address, "", nonce, "", false, false, nil)
	return certificate, err
}
