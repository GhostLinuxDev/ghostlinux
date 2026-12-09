package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

type enrolOptions struct {
	// names are added to the certificate beside the host's address.
	names string
	// fingerprint is the node key the user read from the host's console.
	fingerprint string
}

// hostIdentity is the reply to GET /v1/identity.
type hostIdentity struct {
	Enrolled    bool   `json:"enrolled"`
	Fingerprint string `json:"fingerprint"`
	Request     string `json:"request"`
}

// enrol signs a certificate for a host's own key with the host CA and gives
// it to the host. Run again, it renews the certificate.
//
// A host that has no certificate from the host CA cannot be verified, so the
// first time ghost shows the fingerprint of the key the host presents. The
// user checks it against the one on the host's console, as with SSH.
func enrol(dir string, config appConfig, options deployOptions, enrolment enrolOptions) error {
	if config.Kind == kindService {
		return commandError{2, fmt.Errorf("%s is a background service; run ghost enrol in the folder of the node's app", config.Name)}
	}
	host, target, err := resolveDeployHost(config, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return commandError{2, fmt.Errorf("--timeout must be positive")}
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		return commandError{3, err}
	}
	issuer, err := prepareIssuer(secrets, host)
	if err != nil {
		return commandError{3, err}
	}
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()

	client, err := newDeployClient(dir, config, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	var status deployStatus
	err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	pinned := ""
	var unverified *tls.CertificateVerificationError
	if errors.As(err, &unverified) {
		pinned, err = confirmFingerprint(ctx, client, target.Address, enrolment.fingerprint)
		if err != nil {
			return err
		}
		client.http.CloseIdleConnections()
		client.pin(pinned)
		err = client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	}
	if err != nil {
		return err
	}
	// A new node runs no app until this command gives it its settings.
	if status.App != "" && status.App != config.Name {
		return fmt.Errorf("target serves app %q; expected %q", status.App, config.Name)
	}
	if status.Nonce == "" {
		return fmt.Errorf("%s runs an image from before node identities; it needs a newer GoHost image", host)
	}

	gohost, err := readGohostConfig(dir)
	if err != nil {
		return err
	}
	node, err := nodeSettings(secrets, config, target, gohost)
	if err != nil {
		return commandError{2, err}
	}
	requested, names, certificate, outcome, err := client.installCertificate(ctx, secrets, config, issuer, target.Address, enrolment.names, status.Nonce, pinned, node)
	if err != nil {
		return err
	}
	given, err := client.giveRoots(ctx, secrets, status)
	if err != nil && strings.Contains(err.Error(), "404 Not Found") {
		return fmt.Errorf("the host took its certificate, but its GoHost is from before key lists: upgrade it with ghost upgrade, then enrol it again (%w)", err)
	}
	if err != nil {
		return fmt.Errorf("the host took its certificate, but not the key list: %w", err)
	}

	// Connect again with the usual checks, to see the host serve it.
	client.http.CloseIdleConnections()
	verified, err := newDeployClient(dir, config, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer verified.http.CloseIdleConnections()
	err = verified.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return fmt.Errorf("the host took the certificate but could not then be verified: %w", err)
	}
	if verified.peer == nil || !verified.peer.Equal(certificate) {
		return errors.New("the host took the certificate but is serving another")
	}
	if options.asJSON {
		result := map[string]any{
			"host": host, "fingerprint": requested, "names": names, "expires": certificate.NotAfter, "settings": outcome,
		}
		if given != nil {
			result["key_list"] = given
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	fmt.Printf("%s is enrolled: node key %s\n", host, requested)
	if given != nil {
		fmt.Printf("It holds version %d of the %s key list, and trusts only the keys in it.\n", given.Version, given.Name)
	}
	fmt.Printf("Certificate for %s, valid until %s\n", strings.Join(names, ", "), certificate.NotAfter.Format("2 January 2006"))
	switch outcome {
	case "applied":
		fmt.Printf("%s is set up to run %s. Run ghost deploy to put a release on it:\n  ghost deploy --host %s\n", host, config.Name, host)
	case "stored":
		fmt.Printf("%s has new settings, which it applies when it next restarts.\n", host)
	}
	return nil
}

// nodeSettings returns the encoded settings for a host: what ghost.json says
// about it, where GoHost sends its events and with what key, from the app's
// gohost.env, and the CA certificates it needs from the secrets folder.
func nodeSettings(secrets string, config appConfig, target deployHost, gohost map[string]string) ([]byte, error) {
	logURL := target.LogURL
	if logURL == "" && !target.Manual {
		logURL = gohost["LOGD_URL"]
	}
	node := settings.Node{App: config.Name, Name: target.Name, LogURL: logURL, Private: target.Private, Debug: target.Debug}
	if target.Ingress {
		if target.HTTPS != "" || len(target.RedirectFrom) != 0 {
			return nil, errors.New("a host takes \"ingress\", or \"https\" and \"redirect_from\", not both")
		}
		ca, err := os.ReadFile(filepath.Join(secrets, "host", "ingress-ca.pem"))
		if err != nil {
			return nil, fmt.Errorf("an app node needs the ingress CA's certificate; run ghost credentials: %w", err)
		}
		node.Ingress, node.IngressCA = true, string(ca)
	} else {
		node.HTTPS, node.RedirectFrom = target.HTTPS, target.RedirectFrom
		if node.HTTPS == "" {
			host, _, err := net.SplitHostPort(target.Address)
			if err != nil {
				return nil, err
			}
			node.HTTPS = host
		}
	}
	if logURL != "" {
		// Both are optional: a log URL may check no key, and one with a
		// publicly trusted certificate needs no CA.
		ca, err := os.ReadFile(filepath.Join(secrets, "host", "log-ca.pem"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		node.LogKey, node.LogCA = gohost["LOGD_KEY"], string(ca)
	}
	return node.Encode()
}

// servesApp checks that a host runs the app ghost was run in.
func servesApp(host, serves, app string) error {
	if serves == "" {
		return fmt.Errorf("%s has no settings yet; run: ghost enrol --host %s", host, host)
	}
	if serves != app {
		return fmt.Errorf("target serves app %q; expected %q", serves, app)
	}
	return nil
}

// installCertificate signs a certificate for the host's own key with the host
// CA and gives it to the host, which serves it at once. It uses up nonce, the
// host's one-time value. pinned is the fingerprint of the key the host
// presented when it could not be verified, or empty. node is the host's
// encoded settings, or nil to leave the ones it has. It returns the node
// key's fingerprint, the certificate's names, the certificate, and what the
// host did with the settings.
func (client *deployClient) installCertificate(ctx context.Context, secrets string, config appConfig, issuer nodeIssuer, address, extraNames, nonce, pinned string, nodeSettings []byte) (string, []string, *x509.Certificate, string, error) {
	var node hostIdentity
	err := client.request(ctx, http.MethodGet, "/v1/identity", "", nil, &node)
	if err != nil {
		return "", nil, nil, "", err
	}
	request, err := parseRequest(node.Request)
	if err != nil {
		return "", nil, nil, "", err
	}
	requested := identity.Fingerprint(request.PublicKey)
	if pinned != "" && requested != pinned {
		return "", nil, nil, "", fmt.Errorf("the host asked for a certificate for key %s, not the key it presented", requested)
	}
	names, err := certificateNames(address, extraNames, node.Enrolled, client.peer)
	if err != nil {
		return "", nil, nil, "", commandError{2, err}
	}
	chain, certificate, err := issuer.issue(request, names)
	if err != nil {
		return "", nil, nil, "", err
	}
	signing, err := loadDeployKey(secrets)
	if err != nil {
		return "", nil, nil, "", commandError{3, err}
	}
	signed, err := intent.SignCertificate(signing, intent.Certificate{
		App: config.Name, SHA256: intent.CertificateHash(chain), Nonce: nonce,
		Settings: intent.ConfigHash(nodeSettings),
	})
	if err != nil {
		return "", nil, nil, "", err
	}
	body, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		Settings    []byte `json:"settings,omitempty"`
		intent.Signed
	}{string(chain), nodeSettings, signed})
	if err != nil {
		return "", nil, nil, "", err
	}
	var reply struct {
		Settings string `json:"settings"`
	}
	err = client.request(ctx, http.MethodPut, "/v1/identity", "application/json", bytes.NewReader(body), &reply)
	if err != nil {
		return "", nil, nil, "", err
	}
	return requested, names, certificate, reply.Settings, nil
}

// prepareHostCA returns the host CA, making it the first time, and makes
// sure ghost trusts it for host.
func prepareHostCA(secrets, host string) (*hostCA, error) {
	ca, found, err := loadHostCA(secrets)
	if err != nil {
		return nil, err
	}
	if !found {
		fmt.Fprintln(os.Stderr, "ghost: creating the host CA, which signs the certificates of nodes. Choose a passphrase for its key.")
		passphrase := os.Getenv(hostCAKey.variable)
		if passphrase == "" {
			passphrase, err = hostCAKey.fresh()
			if err != nil {
				return nil, err
			}
		}
		ca, err = createHostCA(secrets, passphrase)
		if err != nil {
			return nil, err
		}
	}
	err = trustHostCA(ca, trustFile(secrets, host))
	if err != nil {
		return nil, err
	}
	return ca, nil
}

// confirmFingerprint returns the fingerprint of the key a host presents,
// once it is known to be the node's: it matches expected, or the user has
// compared it with the host's console and said yes.
func confirmFingerprint(ctx context.Context, client *deployClient, address, expected string) (string, error) {
	config := client.http.Transport.(*http.Transport).TLSClientConfig.Clone()
	config.InsecureSkipVerify = true
	config.VerifyConnection = nil
	raw, err := dialHost(ctx, "tcp", address)
	if err != nil {
		return "", commandError{4, fmt.Errorf("connect to %s: %w", address, err)}
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	err = conn.HandshakeContext(ctx)
	if err != nil {
		return "", commandError{4, fmt.Errorf("connect to %s: %w", address, err)}
	}
	presented := conn.ConnectionState().PeerCertificates
	if len(presented) == 0 {
		return "", errors.New("the host presented no certificate")
	}
	fingerprint := identity.Fingerprint(presented[0].PublicKey)
	if expected != "" {
		if fingerprint != expected {
			return "", fmt.Errorf("the host presents key %s, not %s", fingerprint, expected)
		}
		return fingerprint, nil
	}
	answer, err := askLine(fmt.Sprintf("This host has no certificate from the host CA. It presents the key\n  %s\n"+
		"Its console shows the node's key on a line starting \"GoHost identity: node key\".\n"+
		"Do they match? Type yes to enrol it: ", fingerprint))
	if errors.Is(err, errNoTerminal) {
		return "", fmt.Errorf("the host is not enrolled; pass the fingerprint from its console with --fingerprint: %w", err)
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(answer) != "yes" {
		return "", errors.New("not enrolled: the fingerprint was not confirmed")
	}
	return fingerprint, nil
}

func parseRequest(encoded string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("the host sent no certificate request")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// certificateNames returns the names for a host's certificate: the host in
// its address, any extra names, and on renewal the names it already has.
// App nodes need the address ingress reaches them on among the extra names.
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
