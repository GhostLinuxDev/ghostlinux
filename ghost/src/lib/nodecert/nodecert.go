// Package nodecert issues and renews node certificates using the deploy key.
package nodecert

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Issuer signs node certificates with a deploy key.
type Issuer struct {
	Key ed25519.PrivateKey
}

// NewIssuer requires a deploy key with enrolment permission.
func NewIssuer(secrets string) (Issuer, error) {
	_, list, err := keylist.Read(secrets)
	if err != nil {
		return Issuer{}, err
	}
	key, err := signing.Load(secrets)
	if err != nil {
		return Issuer{}, err
	}
	err = list.Allows(keys.Ed25519Signer(key).Public(), keys.ScopeEnrol, "", keylist.Clock())
	if err != nil {
		return Issuer{}, fmt.Errorf("the deploy key cannot sign node certificates: %w", err)
	}
	return Issuer{key}, nil
}

// Days sets certificate lifetime. Deploy renews after half that time.
const Days = 365

// Issue signs the requested key for names and returns parsed and PEM forms.
func (d Issuer) Issue(request *x509.CertificateRequest, names []string) ([]byte, *x509.Certificate, error) {
	err := request.CheckSignature()
	if err != nil {
		return nil, nil, fmt.Errorf("the node's certificate request is not signed by its key: %w", err)
	}
	if len(names) == 0 {
		return nil, nil, errors.New("a node certificate needs at least one name")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	// Backdate for peers whose clocks lag.
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, Days),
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
	parent := deploykey.IssuerCertificate(d.Key.Public().(ed25519.PublicKey))
	der, err := x509.CreateCertificate(rand.Reader, template, parent, request.PublicKey, d.Key)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), certificate, nil
}

// Identity is the reply to GET /v1/identity.
type Identity struct {
	Enrolled    bool   `json:"enrolled"`
	Fingerprint string `json:"fingerprint"`
	Request     string `json:"request"`
}

// InstallOptions describes the node and the settings to give it.
type InstallOptions struct {
	App, Address, Nonce string
	ExtraNames          string
	// Pinned is the fingerprint presented during first enrolment.
	Pinned   string
	Rekey    bool
	Force    bool
	Settings []byte // nil leaves existing settings alone
}

// InstallResult describes the certificate and what the host did with its settings.
type InstallResult struct {
	Fingerprint string
	Names       []string
	Certificate *x509.Certificate
	Settings    string
}

// Install uses a host nonce to issue a certificate. Rekey rotates the key too.
func (issuer Issuer) Install(ctx context.Context, client *nodeclient.Client, opts InstallOptions) (InstallResult, error) {
	var node Identity
	err := client.Request(ctx, http.MethodGet, "/v1/identity", "", nil, &node)
	if err != nil {
		return InstallResult{}, err
	}
	if opts.Rekey {
		if !node.Enrolled {
			return InstallResult{}, errors.New("the host is not enrolled, so it cannot be rekeyed")
		}
		err = client.Request(ctx, http.MethodPost, "/v1/identity/rekey", "", nil, &node)
		if err != nil {
			return InstallResult{}, fmt.Errorf("have the host make a new key: %w", err)
		}
	}
	request, err := ParseRequest(node.Request)
	if err != nil {
		return InstallResult{}, err
	}
	requested := identity.Fingerprint(request.PublicKey)
	if opts.Pinned != "" && requested != opts.Pinned {
		return InstallResult{}, fmt.Errorf("the host asked for a certificate for key %s, not the key it presented", requested)
	}
	names, err := certificateNames(opts.Address, opts.ExtraNames, node.Enrolled, client.Peer)
	if err != nil {
		return InstallResult{}, exit.Usage(err)
	}
	chain, certificate, err := issuer.Issue(request, names)
	if err != nil {
		return InstallResult{}, err
	}
	signed, err := intent.SignCertificate(issuer.Key, intent.Certificate{
		App: opts.App, SHA256: intent.CertificateHash(chain), Nonce: opts.Nonce,
		Settings: intent.ConfigHash(opts.Settings),
	})
	if err != nil {
		return InstallResult{}, err
	}
	body := struct {
		Certificate string `json:"certificate"`
		Settings    []byte `json:"settings,omitempty"`
		Force       bool   `json:"force,omitempty"`
		intent.Signed
	}{string(chain), opts.Settings, opts.Force, signed}
	var reply struct {
		Settings string `json:"settings"`
	}
	err = client.RequestJSON(ctx, http.MethodPut, "/v1/identity", body, &reply)
	if err != nil {
		return InstallResult{}, err
	}
	return InstallResult{requested, names, certificate, reply.Settings}, nil
}

// ParseRequest decodes the PEM certificate request a node sends.
func ParseRequest(encoded string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("the host sent no certificate request")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// Include the address and extra names, preserving existing names on renewal.
func certificateNames(address, extra string, renewing bool, current *x509.Certificate) ([]string, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	names := []string{host}
	for _, name := range strings.Split(extra, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if net.ParseIP(name) == nil && strings.ContainsAny(name, " /:@") {
			return nil, fmt.Errorf("invalid certificate name %q", name)
		}
		names = append(names, name)
	}
	if renewing && current != nil {
		names = append(names, current.DNSNames...)
		for _, ip := range current.IPAddresses {
			names = append(names, ip.String())
		}
	}
	// Keep the first of each, so the host's own address stays first.
	var unique []string
	for _, name := range names {
		if !slices.Contains(unique, name) {
			unique = append(unique, name)
		}
	}
	return unique, nil
}

// Renew attempts renewal halfway through the certificate lifetime. Failures warn
// without blocking deploy. Return fresh status because renewal consumes the nonce.
func Renew(ctx context.Context, client *nodeclient.Client, app config.App, host string, status nodeclient.Status, quiet bool) (nodeclient.Status, error) {
	if !(nodeclient.RenewalDue(client.Peer, time.Now()) || client.ReissueDue(app.Secrets)) {
		return status, nil
	}
	expires := client.Peer.NotAfter
	certificate, err := renewCertificate(ctx, client, app, host, status.Nonce)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not renew the certificate of %s, which expires on %s: %v\nRenew it with: ghost enrol --host %s\n",
			host, expires.Format("2 January 2006"), err, host)
	}

	// Reconnect to verify the new certificate and fetch the next nonce.
	client.Close()
	status, err = client.Status(ctx)
	if err != nil || certificate == nil {
		return status, err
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

func renewCertificate(ctx context.Context, client *nodeclient.Client, app config.App, host, nonce string) (*x509.Certificate, error) {
	issuer, err := NewIssuer(app.Secrets)
	if err != nil {
		return nil, err
	}
	// A renewal leaves the node's settings as they are.
	result, err := issuer.Install(ctx, client, InstallOptions{
		App: app.Name, Address: app.Hosts[host].Address, Nonce: nonce,
	})
	return result.Certificate, err
}
