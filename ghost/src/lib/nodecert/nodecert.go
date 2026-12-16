// Package nodecert gives nodes their certificates: the deploy key signs a
// certificate for the key a node made, which ghost installs on the node when
// it enrols it and renews as it deploys.
package nodecert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Issuer signs node certificates with a deploy key.
type Issuer struct {
	Key ed25519.PrivateKey
}

// IssuerCertificate describes a deploy key as the issuer of node
// certificates. It is no CA certificate: ghost checks a node's certificate
// against the key itself, so nothing else in it is trusted. Its name, the
// issuer on every node certificate, says nothing of GoHost, as a scanner sees
// it on the certificate a node serves.
func IssuerCertificate(key ed25519.PublicKey) *x509.Certificate {
	sum := sha256.Sum256(key)
	return &x509.Certificate{
		Subject:            pkix.Name{CommonName: "deploy key " + keys.Ed25519Key(key).Fingerprint()},
		SubjectKeyId:       sum[:20],
		PublicKey:          key,
		PublicKeyAlgorithm: x509.Ed25519,
	}
}

// Issue signs a certificate for the key in a node's request, for names,
// and returns it as PEM and parsed.
func (d Issuer) Issue(request *x509.CertificateRequest, names []string) ([]byte, *x509.Certificate, error) {
	return issueNodeCertificate(request, names, IssuerCertificate(d.Key.Public().(ed25519.PublicKey)), d.Key)
}

// NewIssuer returns the deploy key as the issuer of node certificates, if
// the key list lets it enrol.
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

// Days is how long a node's certificate lasts. ghost enrol
// renews it, and so does ghost deploy once it is past half its life.
const Days = 365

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

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Identity is the reply to GET /v1/identity.
type Identity struct {
	Enrolled    bool   `json:"enrolled"`
	Fingerprint string `json:"fingerprint"`
	Request     string `json:"request"`
}

// Install signs a certificate for the host's own key with the host
// CA and gives it to the host, which serves it at once. It uses up nonce, the
// host's one-time value. pinned is the fingerprint of the key the host
// presented when it could not be verified, or empty. With rekey, the host
// makes a new key and the certificate is for that one, which the host
// switches to as it installs it. With force, the host takes settings whose
// deploy_from leaves out ghost's address. node is the host's
// encoded settings, or nil to leave the ones it has. It returns the node
// key's fingerprint, the certificate's names, the certificate, and what the
// host did with the settings.
func Install(ctx context.Context, client *nodeclient.Client, secrets, app string, issuer Issuer, address, extraNames, nonce, pinned string, rekey, force bool, nodeSettings []byte) (string, []string, *x509.Certificate, string, error) {
	var node Identity
	err := client.Request(ctx, http.MethodGet, "/v1/identity", "", nil, &node)
	if err != nil {
		return "", nil, nil, "", err
	}
	if rekey {
		if !node.Enrolled {
			return "", nil, nil, "", errors.New("the host is not enrolled, so it cannot be rekeyed")
		}
		err = client.Request(ctx, http.MethodPost, "/v1/identity/rekey", "", nil, &node)
		if err != nil {
			return "", nil, nil, "", fmt.Errorf("have the host make a new key: %w", err)
		}
	}
	request, err := ParseRequest(node.Request)
	if err != nil {
		return "", nil, nil, "", err
	}
	requested := identity.Fingerprint(request.PublicKey)
	if pinned != "" && requested != pinned {
		return "", nil, nil, "", fmt.Errorf("the host asked for a certificate for key %s, not the key it presented", requested)
	}
	names, err := certificateNames(address, extraNames, node.Enrolled, client.Peer)
	if err != nil {
		return "", nil, nil, "", exit.Usage(err)
	}
	chain, certificate, err := issuer.Issue(request, names)
	if err != nil {
		return "", nil, nil, "", err
	}
	key, err := signing.Load(secrets)
	if err != nil {
		return "", nil, nil, "", exit.Failed(err)
	}
	signed, err := intent.SignCertificate(key, intent.Certificate{
		App: app, SHA256: intent.CertificateHash(chain), Nonce: nonce,
		Settings: intent.ConfigHash(nodeSettings),
	})
	if err != nil {
		return "", nil, nil, "", err
	}
	body, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		Settings    []byte `json:"settings,omitempty"`
		Force       bool   `json:"force,omitempty"`
		intent.Signed
	}{string(chain), nodeSettings, force, signed})
	if err != nil {
		return "", nil, nil, "", err
	}
	var reply struct {
		Settings string `json:"settings"`
	}
	err = client.Request(ctx, http.MethodPut, "/v1/identity", "application/json", bytes.NewReader(body), &reply)
	if err != nil {
		return "", nil, nil, "", err
	}
	return requested, names, certificate, reply.Settings, nil
}

// ParseRequest decodes the PEM certificate request a node sends.
func ParseRequest(encoded string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("the host sent no certificate request")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// certificateNames returns the names for a host's certificate: the host in
// its address, any extra names, and on renewal the names it already has.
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

// Renew gives a host a new certificate during a deploy, once the one it
// serves is past half its life. A deploy matters more than a renewal, so a
// renewal that fails is reported and the deploy carries on. A renewal uses up
// the host's one-time value, so Renew returns the host's status afterwards.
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
	issuer, err := NewIssuer(app.Secrets)
	if err != nil {
		return nil, err
	}
	// A renewal leaves the node's settings as they are.
	_, _, certificate, _, err := Install(ctx, client, app.Secrets, app.Name, issuer, app.Hosts[host].Address, "", nonce, "", false, false, nil)
	return certificate, err
}
