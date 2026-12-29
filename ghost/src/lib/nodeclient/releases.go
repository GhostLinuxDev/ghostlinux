package nodeclient

import (
	"context"
	"time"
)

// Inspect returns status without the deploy nonce and includes certificate expiry.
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
