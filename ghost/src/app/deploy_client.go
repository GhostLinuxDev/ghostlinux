package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

// dialHost opens the connection to a host. Tests replace it.
var dialHost = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

type deployClient struct {
	baseURL string
	http    *http.Client
	verbose bool
	// service is the background service or helper this client deploys, or
	// empty for the node's app, and kind is its kind.
	service string
	kind    string
	// peer is the certificate the host last presented.
	peer *x509.Certificate
	// window is the host's update window in ghost.json, if it names one.
	window string
}

func newDeployClient(dir string, app config.App, host, address string, verbose bool) (*deployClient, error) {
	name, port, err := net.SplitHostPort(address)
	parsed, urlErr := url.Parse("https://" + address)
	if err != nil || urlErr != nil || name == "" || port == "" || parsed.Host != address || parsed.User != nil {
		return nil, exit.Usage(fmt.Errorf("host %q requires an address in host:port form", host))
	}
	secrets, err := config.SecretsDir(dir, app)
	if err != nil {
		return nil, exit.Failed(err)
	}
	config, verifier, err := deployTLSConfig(secrets, host)
	if err != nil {
		return nil, exit.Failed(err)
	}
	client := &deployClient{
		baseURL: parsed.String(),
		http: &http.Client{
			Transport: &http.Transport{TLSClientConfig: config, TLSHandshakeTimeout: 10 * time.Second,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					return dialHost(ctx, network, address)
				}},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
		verbose: verbose,
		window:  app.Hosts[host].UpdateWindow,
	}
	if app.Background() {
		client.service, client.kind = app.Name, app.Kind
	}
	// ghost checks the host's certificate itself, since a deploy key that
	// signs one is no CA that Go's checks know.
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		err := verifier.verify(state, name)
		if err != nil {
			return err
		}
		client.peer = state.PeerCertificates[0]
		return nil
	}
	return client, nil
}

// pin makes the client accept only a host presenting the public key with
// this fingerprint, whoever signed its certificate. It is for a node that has
// no certificate from the deploy key yet.
func (client *deployClient) pin(fingerprint string) {
	config := client.http.Transport.(*http.Transport).TLSClientConfig
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		leaf := state.PeerCertificates[0]
		if identity.Fingerprint(leaf.PublicKey) != fingerprint {
			return fmt.Errorf("the host presented another key than %s", fingerprint)
		}
		client.peer = leaf
		return nil
	}
}

// warnBeforeExpiry tells the user when the host's certificate is close to
// expiring. A deploy renews it long before, so this is for a dry run.
func (client *deployClient) warnBeforeExpiry(host string) {
	if client.peer == nil {
		return
	}
	now := time.Now()
	if daysLeft(client.peer, now) < 30 {
		fmt.Fprintf(os.Stderr, "ghost: the certificate of %s expires in %d days. Renew it with: ghost enrol --host %s\n", host, daysLeft(client.peer, now), host)
	}
}

// deployTLSConfig returns the TLS config for the deploy API of host, and
// what checks the certificate host presents.
func deployTLSConfig(secrets, host string) (*tls.Config, *hostVerifier, error) {
	err := config.CheckPrivateDir(secrets)
	if err != nil {
		return nil, nil, err
	}
	err = config.CheckPrivateDir(filepath.Join(secrets, "deploy"))
	if err != nil {
		return nil, nil, err
	}

	key, err := loadDeployKey(secrets)
	if err != nil {
		return nil, nil, fmt.Errorf("load the deploy key: %w", err)
	}
	cert, err := deploykey.ClientCertificate(key)
	if err != nil {
		return nil, nil, err
	}
	verifier, err := newHostVerifier(secrets)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, verifier, nil
}

// errOldImage refuses a node whose GoHost is older than release 2026.12.3,
// the oldest this ghost works with. A node from before it gives no update
// client's status, and one from before signed deploy intents no one-time value.
var errOldImage = errors.New("the node runs a GoHost from before release 2026.12.3: upgrade it with the ghost of that release, using ghost upgrade --release 2026.12.3, or put a new image on it")

// status returns the host's status, and refuses a node too old for this
// ghost. A background service's status is its own and has no update client,
// but its node gives a one-time value for it as for the app.
func (client *deployClient) status(ctx context.Context) (deployStatus, error) {
	var status deployStatus
	err := client.request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return status, err
	}
	if status.Nonce == "" || client.service == "" && status.Updates == nil {
		return status, errOldImage
	}
	return status, nil
}

// request calls the deploy API. A client for a background service calls the
// service's own routes, which mirror the app's under /v1/services/{name}.
func (client *deployClient) request(ctx context.Context, method, path, contentType string, body io.Reader, result any) error {
	if client.service != "" && path != "/v1/identity" && path != "/v1/keys" && path != "/v1/claim" {
		// A helper is kept among the services. The kind makes an empty store
		// on the node one of this kind, and has a node refuse a name that it
		// holds as the other.
		path = "/v1/services/" + client.service + strings.TrimPrefix(path, "/v1") + "?kind=" + client.kind
	}
	req, err := http.NewRequestWithContext(ctx, method, client.baseURL+path, body)
	if err != nil {
		return err
	}
	// A body read from a file says its length and how to read it again, as
	// one in memory does.
	if file, ok := body.(*fileBody); ok {
		req.ContentLength = file.length
		req.GetBody = file.again
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if client.verbose {
		fmt.Fprintf(os.Stderr, "%s %s\n", method, path)
	}
	resp, err := client.http.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return exit.Timeout(fmt.Errorf("%s %s: %w", method, path, ctx.Err()))
		}
		return exit.Unreachable(fmt.Errorf("%s %s: %w%s", method, path, err, restartHint(err, client.window)))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return exit.Timeout(fmt.Errorf("read %s response: %w", path, ctx.Err()))
		}
		return exit.Unreachable(fmt.Errorf("read %s response: %w", path, err))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(data, &failure) == nil && failure.Error != "" {
			return statusError{resp.StatusCode, fmt.Sprintf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(failure.Error))}
		}
		return statusError{resp.StatusCode, fmt.Sprintf("%s %s: %s", method, path, resp.Status)}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(data, result); err != nil {
		return fmt.Errorf("decode %s response: %w", path, err)
	}
	return nil
}

// statusError is a host's answer to a request that failed, with its HTTP
// status.
type statusError struct {
	status  int
	message string
}

func (e statusError) Error() string { return e.message }

// restartHint says, after an error that a host refused the connection, that
// the node may be restarting, as it does to upgrade in its update window,
// and is otherwise empty. GoHost's port for ghost is closed while it starts.
func restartHint(err error, window string) string {
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return ""
	}
	if window == "" {
		return ". The node may be restarting, as it does to upgrade in its update window: try again in a minute"
	}
	return fmt.Sprintf(". The node may be restarting, as it does to upgrade in its update window, %s UTC: try again in a minute", window)
}
