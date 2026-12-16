package app

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

// renew gives a host a new certificate during a deploy, once the one it
// serves is past half its life. A deploy matters more than a renewal, so a
// renewal that fails is reported and the deploy carries on. A renewal uses up
// the host's one-time value, so renew returns the host's status afterwards.
func renew(ctx context.Context, client *nodeclient.Client, app config.App, host string, status nodeclient.Status, quiet bool) (nodeclient.Status, error) {
	if !(nodeclient.RenewalDue(client.Peer, time.Now()) || client.ReissueDue(app.Secrets)) {
		return status, nil
	}
	expires := client.Peer.NotAfter
	certificate, err := renewCertificate(ctx, client, app, host, status.Nonce)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not renew the certificate of %s, which expires on %s: %v\nRenew it with: ghost enrol --host %s\n",
			host, expires.Format("2 January 2006"), err, host)
	}

	// Connect again, to see the host serve the certificate and to read its
	// next one-time value.
	client.Close()
	status, err = client.Status(ctx)
	if err != nil {
		return status, err
	}
	if certificate == nil {
		return status, nil
	}
	if client.Peer == nil || !client.Peer.Equal(certificate) {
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
func renewCertificate(ctx context.Context, client *nodeclient.Client, app config.App, host, nonce string) (*x509.Certificate, error) {
	issuer, err := nodeIssuer(app.Secrets)
	if err != nil {
		return nil, err
	}
	// A renewal leaves the node's settings as they are.
	_, _, certificate, _, err := installCertificate(ctx, client, app.Secrets, app.Name, issuer, app.Hosts[host].Address, "", nonce, "", false, false, nil)
	return certificate, err
}
