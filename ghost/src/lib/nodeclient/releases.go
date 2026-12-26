package nodeclient

import (
	"context"
	"net/http"
	"slices"
	"time"
)

// Release identifies a stored release. Named bootstrap releases have no SHA256.
type Release struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// Releases lists the host's stored releases, including named bootstrap releases.
func (client *Client) Releases(ctx context.Context) ([]Release, error) {
	var list struct {
		Releases []Release `json:"releases"`
	}
	err := client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &list)
	return list.Releases, err
}

// Inspect includes stored release IDs and certificate expiry for ghost status.
// This read-only command also works on old nodes that Status refuses.
func (client *Client) Inspect(ctx context.Context) (Status, error) {
	status, err := client.readStatus(ctx)
	if err != nil {
		return Status{}, err
	}
	err = ServesApp(client.host, status.App, client.app)
	if err != nil {
		return Status{}, err
	}
	status.Nonce = ""
	releases, err := client.Releases(ctx)
	if err != nil {
		return Status{}, err
	}
	status.Releases = make([]string, 0, len(releases))
	for _, r := range releases {
		status.Releases = append(status.Releases, r.ID)
	}
	slices.Sort(status.Releases)
	if client.Peer != nil {
		status.CertificateExpires = &client.Peer.NotAfter
	}
	return status, nil
}

// ActivationPoll is how often ghost asks a node whether the release it
// activated is running. It asks once straight away, for a release that
// needs no start or fails at once, and then leaves the app twice this long
// before it asks again, since a start takes two or three seconds. The node
// limits how often a key may ask.
var ActivationPoll = time.Second

// WaitForActivation returns the last status when the requested release reaches
// a final state or the deadline passes. Each command reports the outcome itself.
func (client *Client) WaitForActivation(ctx context.Context, target string) (Status, error) {
	wait := time.NewTimer(2 * ActivationPoll)
	defer wait.Stop()
	for {
		status, err := client.AppStatus(ctx)
		status.Nonce = ""
		if err != nil {
			return status, err
		}
		if status.Activation.SHA256 == target {
			switch status.Activation.State {
			case "active", "pending_restart", "rolled_back":
				return status, nil
			}
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-wait.C:
		}
		wait.Reset(ActivationPoll)
	}
}
