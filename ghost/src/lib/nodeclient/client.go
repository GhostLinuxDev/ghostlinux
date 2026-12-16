// Package nodeclient talks to a node's deploy API for ghost: it connects
// with the deploy key's client certificate, checks the certificate the node
// presents against the key list, and sends requests and reads the node's
// status.
package nodeclient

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
	"strings"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
)

// Dial opens the connection to a host. Tests replace it.
var Dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

// ActivationPoll is how often ghost asks a node whether the release it
// activated is running. It asks once straight away, for a release that
// needs no start or fails at once, and then leaves the app twice this long
// before it asks again, since a start takes two or three seconds. The node
// limits how often a key may ask.
var ActivationPoll = time.Second

// Client calls one host's deploy API.
type Client struct {
	// Peer is the certificate the host last presented.
	Peer *x509.Certificate

	baseURL string
	http    *http.Client
	verbose bool
	// service is the background service or helper this client deploys, or
	// empty for the node's app, and kind is its kind.
	service string
	kind    string
	// window is the host's update window in ghost.json, if it names one.
	window string
}

// New returns a client for host of app at address, in host:port form. It
// prints each request when verbose is set.
func New(app config.App, host, address string, verbose bool) (*Client, error) {
	name, port, err := net.SplitHostPort(address)
	parsed, urlErr := url.Parse("https://" + address)
	if err != nil || urlErr != nil || name == "" || port == "" || parsed.Host != address || parsed.User != nil {
		return nil, exit.Usage(fmt.Errorf("host %q requires an address in host:port form", host))
	}
	config, verifier, err := tlsConfig(app.Secrets)
	if err != nil {
		return nil, exit.Failed(err)
	}
	client := &Client{
		baseURL: parsed.String(),
		http: &http.Client{
			Transport: &http.Transport{TLSClientConfig: config, TLSHandshakeTimeout: 10 * time.Second,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					return Dial(ctx, network, address)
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
		client.Peer = state.PeerCertificates[0]
		return nil
	}
	return client, nil
}

// Close closes the client's idle connections, so that the next request
// connects again.
func (client *Client) Close() {
	client.http.CloseIdleConnections()
}

// Pin makes the client accept only a host presenting the public key with
// this fingerprint, whoever signed its certificate. It is for a node that has
// no certificate from the deploy key yet.
func (client *Client) Pin(fingerprint string) {
	config := client.http.Transport.(*http.Transport).TLSClientConfig
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		leaf := state.PeerCertificates[0]
		if identity.Fingerprint(leaf.PublicKey) != fingerprint {
			return fmt.Errorf("the host presented another key than %s", fingerprint)
		}
		client.Peer = leaf
		return nil
	}
}

// PresentedFingerprint returns the fingerprint of the key the host at
// address presents, which must be expected if it is not empty. It checks
// nothing else of the host's certificate.
func (client *Client) PresentedFingerprint(ctx context.Context, address, expected string) (string, error) {
	config := client.http.Transport.(*http.Transport).TLSClientConfig.Clone()
	config.InsecureSkipVerify = true
	config.VerifyConnection = nil
	raw, err := Dial(ctx, "tcp", address)
	if err != nil {
		return "", exit.Unreachable(fmt.Errorf("connect to %s: %w", address, err))
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	err = conn.HandshakeContext(ctx)
	if err != nil {
		return "", exit.Unreachable(fmt.Errorf("connect to %s: %w", address, err))
	}
	presented := conn.ConnectionState().PeerCertificates
	if len(presented) == 0 {
		return "", errors.New("the host presented no certificate")
	}
	fingerprint := identity.Fingerprint(presented[0].PublicKey)
	if expected != "" && fingerprint != expected {
		return "", fmt.Errorf("the host presents key %s, not %s", fingerprint, expected)
	}
	return fingerprint, nil
}

// WarnBeforeExpiry tells the user when the host's certificate is close to
// expiring. A deploy renews it long before, so this is for a dry run.
func (client *Client) WarnBeforeExpiry(host string) {
	if client.Peer == nil {
		return
	}
	now := time.Now()
	if DaysLeft(client.Peer, now) < 30 {
		fmt.Fprintf(os.Stderr, "ghost: the certificate of %s expires in %d days. Renew it with: ghost enrol --host %s\n", host, DaysLeft(client.Peer, now), host)
	}
}

// ErrOldImage refuses a node whose GoHost is older than release 2026.12.3,
// the oldest this ghost works with. A node from before it gives no update
// client's status, and one from before signed deploy intents no one-time value.
var ErrOldImage = errors.New("the node runs a GoHost from before release 2026.12.3: upgrade it with the ghost of that release, using ghost upgrade --release 2026.12.3, or put a new image on it")

// Status returns the host's status, and refuses a node too old for this
// ghost. A background service's status is its own and has no update client,
// but its node gives a one-time value for it as for the app.
func (client *Client) Status(ctx context.Context) (Status, error) {
	var status Status
	err := client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	if err != nil {
		return status, err
	}
	if status.Nonce == "" || client.service == "" && status.Updates == nil {
		return status, ErrOldImage
	}
	return status, nil
}

// Request calls the deploy API, and decodes the JSON reply into result
// unless it is nil. A client for a background service calls the service's
// own routes, which mirror the app's under /v1/services/{name}.
func (client *Client) Request(ctx context.Context, method, path, contentType string, body io.Reader, result any) error {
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
	if file, ok := body.(*FileBody); ok {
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
			return StatusError{resp.StatusCode, fmt.Sprintf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(failure.Error))}
		}
		return StatusError{resp.StatusCode, fmt.Sprintf("%s %s: %s", method, path, resp.Status)}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(data, result); err != nil {
		return fmt.Errorf("decode %s response: %w", path, err)
	}
	return nil
}

// StatusError is a host's answer to a request that failed, with its HTTP
// status.
type StatusError struct {
	Status  int
	message string
}

func (e StatusError) Error() string { return e.message }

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
