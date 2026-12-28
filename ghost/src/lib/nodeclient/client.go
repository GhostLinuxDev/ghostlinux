// Package nodeclient authenticates ghost to the deploy API and verifies node
// certificates against the key list.
package nodeclient

import (
	"bytes"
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

// Client calls one host's deploy API.
type Client struct {
	// Peer is the certificate the host last presented.
	Peer *x509.Certificate

	baseURL string
	http    *http.Client
	verbose bool
	// The configured app is also the service route name when kind is set.
	host, app, kind string
	// window is the host's update window in ghost.json, if it names one.
	window string
}

// New configures a host client with optional request logging.
func New(app config.App, host string, verbose bool) (*Client, error) {
	address := app.Hosts[host].Address
	name, port, err := net.SplitHostPort(address)
	parsed, urlErr := url.Parse("https://" + address)
	if err != nil || urlErr != nil || name == "" || port == "" || parsed.Host != address || parsed.User != nil {
		return nil, exit.Usage(fmt.Errorf("host %q requires an address in host:port form", host))
	}
	config, err := tlsConfig(app.Secrets, name)
	if err != nil {
		return nil, exit.Failed(err)
	}
	client := &Client{
		baseURL: parsed.String(),
		host:    host,
		app:     app.Name,
		kind:    app.Kind,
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
	// This runs once Go has accepted the host's certificate.
	config.VerifyConnection = func(state tls.ConnectionState) error {
		client.Peer = state.PeerCertificates[0]
		return nil
	}
	return client, nil
}

// Close drops idle connections to force a new handshake on the next request.
func (client *Client) Close() {
	client.http.CloseIdleConnections()
}

// TrustKey pins the host key regardless of signer for initial enrolment, when the
// self-signed certificate lacks an address.
func (client *Client) TrustKey(fingerprint string) {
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

// WarnBeforeExpiry flags expiring certificates during dry runs.
func (client *Client) WarnBeforeExpiry(host string) {
	if client.Peer == nil {
		return
	}
	now := time.Now()
	if DaysLeft(client.Peer, now) < 30 {
		fmt.Fprintf(os.Stderr, "ghost: the certificate of %s expires in %d days. Renew it with: ghost enrol --host %s\n", host, DaysLeft(client.Peer, now), host)
	}
}

// ErrOldImage indicates a node predating 2026.12.3, missing update status or a
// deploy nonce.
var ErrOldImage = errors.New("the node runs a GoHost from before release 2026.12.3: upgrade it with the ghost of that release, using ghost upgrade --release 2026.12.3, or put a new image on it")

func (client *Client) readStatus(ctx context.Context) (Status, error) {
	var status Status
	err := client.Request(ctx, http.MethodGet, "/v1/status", "", nil, &status)
	return status, err
}

// Status rejects unsupported nodes. Service status requires a nonce but omits
// update information.
func (client *Client) Status(ctx context.Context) (Status, error) {
	status, err := client.readStatus(ctx)
	if err != nil {
		return status, err
	}
	if status.Nonce == "" || client.kind == "" && status.Updates == nil {
		return status, ErrOldImage
	}
	return status, nil
}

// ServesApp checks that a host runs the app ghost was run in.
func ServesApp(host, serves, app string) error {
	if serves == "" {
		return fmt.Errorf("%s has no settings yet; run: ghost enrol --host %s", host, host)
	}
	if serves != app {
		return fmt.Errorf("target serves app %q; expected %q", serves, app)
	}
	return nil
}

// AppStatus checks that the node is configured for this app before changing it.
func (client *Client) AppStatus(ctx context.Context) (Status, error) {
	status, err := client.Status(ctx)
	if err != nil {
		return status, err
	}
	return status, ServesApp(client.host, status.App, client.app)
}

// RequestJSON sends a JSON request and optionally decodes its response.
func (client *Client) RequestJSON(ctx context.Context, method, path string, value, result any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return client.Request(ctx, method, path, "application/json", bytes.NewReader(body), result)
}

// Request calls the deploy API and optionally decodes JSON into result. Service
// routes mirror app routes under /v1/services/{name}.
func (client *Client) Request(ctx context.Context, method, path, contentType string, body io.Reader, result any) error {
	if client.kind != "" && path != "/v1/identity" && path != "/v1/keys" && path != "/v1/claim" {
		// Helpers share service storage. Kind initializes empty stores and
		// prevents name collisions across kinds.
		path = "/v1/services/" + client.app + strings.TrimPrefix(path, "/v1") + "?kind=" + client.kind
	}
	req, err := http.NewRequestWithContext(ctx, method, client.baseURL+path, body)
	if err != nil {
		return err
	}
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
			return StatusError{Status: resp.StatusCode, code: failure.Code, message: fmt.Sprintf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(failure.Error))}
		}
		return StatusError{Status: resp.StatusCode, message: fmt.Sprintf("%s %s: %s", method, path, resp.Status)}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(data, result); err != nil {
		return fmt.Errorf("decode %s response: %w", path, err)
	}
	return nil
}

// StatusError preserves the host's HTTP status and error response.
type StatusError struct {
	Status  int
	code    string
	message string
}

func (e StatusError) Error() string { return e.message }

// A refused connection may mean the deploy port is closed during restart.
func restartHint(err error, window string) string {
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return ""
	}
	if window == "" {
		return ". The node may be restarting, as it does to upgrade in its update window: try again in a minute"
	}
	return fmt.Sprintf(". The node may be restarting, as it does to upgrade in its update window, %s UTC: try again in a minute", window)
}
