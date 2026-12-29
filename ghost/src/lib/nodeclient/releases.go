package nodeclient

import (
	"context"
	"net/http"
	"slices"
	"time"
)

// Releases uses the status snapshot. Only older managers omit the list.
func (client *Client) Releases(ctx context.Context, status *Status) ([]string, error) {
	if status.Releases != nil {
		return status.Releases, nil
	}
	var list struct {
		Releases []struct {
			ID string `json:"id"`
		} `json:"releases"`
	}
	if err := client.Request(ctx, http.MethodGet, client.WorkloadPath("/releases"), "", nil, &list); err != nil {
		return nil, err
	}
	ids := make([]string, len(list.Releases))
	for i, release := range list.Releases {
		ids[i] = release.ID
	}
	slices.Sort(ids)
	return ids, nil
}

// Inspect includes release IDs and certificate expiry even on older nodes.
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
	status.Releases, err = client.Releases(ctx, &status)
	if err != nil {
		return Status{}, err
	}
	if client.Peer != nil {
		status.CertificateExpires = &client.Peer.NotAfter
	}
	return status, nil
}

// ActivationPoll sets the regular interval. Probe immediately for failures, then
// wait twice the interval for startup to respect per-key rate limits.
var ActivationPoll = time.Second

// WaitForActivation returns the last status at completion or timeout.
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
